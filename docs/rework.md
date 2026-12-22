# Rework: web UI, addresses, NAT — plan

Status: planned (2026-12-21). Nothing is deployed yet, so URLs, settings and
APIs change freely; no backward compatibility.

## Web UI

A new UI in the style of omni (Vue 3, TypeScript, Vite, Tailwind 4, omni's
tokens), built and embedded into the one `vpngw` binary. The Go templates and
htmx go away; handlers become a JSON API under `/api/` with SSE streams.

Each node's panel shows the whole mesh and manages only its own node; a node
page links to that node's panel when its address is known.

Structure: a sidebar with sections and problem counters, a page header with
state chips, tabs inside an entity, cards.

- **Home** — this node's health, sessions and traffic, nodes up/down, pools.
- **Problems** — everything now spread over pages: links down, path MTU,
  policy problems, IdP errors, pool problems, endpoints the certificate does
  not cover, overlapping routed ranges.
- **Access**: Sessions (live) · Users (tabs: overview, networks, traffic,
  sessions, activity) · Groups (new: each IdP group's networks, pool, DNS,
  `vpnGateway`, domains, policy, members, problems; what-if for `user@group`).
- **Mesh**: Map · Nodes (this node included: identity, key, listen, exports,
  transit) · Links (neighbours, add with a join string first and by hand under
  Advanced, refused connections) · Networks (every network of the mesh, who
  offers it, exits, rules, NAT or routed) · Trace (also from a session and a
  user).
- **Gateway**: Services and certificate, Firewall (counters, ruleset, blocks),
  Journal.
- **Settings** — forms by meaning (identity, protocols, addresses, mesh) with
  the variable name in small print; Configs under Advanced.
- **Search** (Ctrl+K): an address finds its session, user, node, network or
  pool.
- The user portal (My VPN, instructions, sign-in) keeps its own simple layout
  without the sidebar.

## Stages

| # | Stage | Result |
|---|---|---|
| N1 | Pools | site pools for all protocols or per protocol with several ranges, `vpnPool` in groups, per-session routes, refusals with reasons ([addressing.md](addressing.md)) |
| N2 | Routed sources | `ROUTED_SOURCES`, pools and sources in node records, NAT skipped both ways, problems for overlaps; e2e on the lab: branch ↔ dc with real addresses |
| U0 | UI frame | `web/`, omni theme, shell, JSON API and auth, embedding, Dockerfile and Makefile; behind an Ingress: `TRUSTED_PROXIES`, plain HTTP portal |
| U1 | Access | Home, Problems, Sessions, Users, Journal |
| U2 | Mesh | Map, Nodes, Links, Networks, Trace |
| N3 | NAT in the UI | translations on every hop in Trace and checks, "seen as" and return routes on Networks, Groups and what-if |
| U3 | The rest | Services, Firewall, Settings, Configs, user portal, sign-in; templates and htmx removed (tasks below) |
| A | Automatic by default | no keys, certificates or daemon configs to make or copy by hand: the mesh and the VPN protocols set themselves up; manual and declarative settings stay as an override |
| K | Kubernetes | manifest example in `deploy/k8s` (Deployment with and without `hostNetwork`, LoadBalancer Service for the VPN, Ingress for the portal), checked on a cluster with Cilium and its BGP control plane against [addressing.md](addressing.md#kubernetes) |
| H | Helm chart | the Kubernetes manifests become a Helm chart in `deploy/k8s/vpngw` (the kustomize base goes away), the lab rolls out `vpn-k8s` with it |
| M | Detailed map | nodes as cards with their public address, country and the ranges behind them; users with their country, both addresses and what they may reach; links with traffic per direction and their load |

vpngw runs both on plain hosts (Docker, host network) and in Kubernetes, with
the limits listed in [addressing.md](addressing.md#kubernetes).

**Automatic by default, manual as a fallback.** The operator does not deal
with tunnel keys, PSKs, VPN protocol configs, their keys and certificates:
vpngw generates, derives, distributes and renews them itself. Every such
value can still be set by hand (environment, panel) — in case something
goes wrong, and for declarative deployments (compose `.env`, Kubernetes
Secrets) — and a value set by hand wins over the automatic one. This holds
for every stage: a new setting comes with a working automatic default.

Each stage: tests, docs in the same commit, rollout to the lab and a check
there.

## Tasks

Done so far (2026-12-21): the plan, [addressing.md](addressing.md); N1; N2; U0;
U1; U2; N3; U3; A; K; H; M (2026-12-22);
OpenVPN
with an address outside its `server` subnet checked on Linux (works, see
*Daemons*); the test cluster and the image registry checked (below).

### N1 — Pools

- [x] ocserv: a `Framed-IP-Address` outside `ipv4-network` (works, see
      [addressing.md](addressing.md#daemons)).
- [x] Per-session routes: OpenVPN a `/32` into its interface (vpngw adds
      it); ocserv none (its point-to-point `vpnsN` brings the `/32`);
      strongSwan none (per-session selectors). `Framed-IP-Netmask` is the
      mask of the session's range, not of the site pool.
- [x] `VPN_POOLS`: one range for all protocols (default `10.250.0.0/18`) or
      per protocol with several ranges each; config parsing, validation,
      settings help.
- [x] IPAM: allocate from the session's pool (group pool, else the
      protocol's ranges in order); shared allocator per group range.
- [x] IdP claim `vpnPool` (CIDR) per group; plain login `user`: the pool its
      groups agree on, none: site pools, different: refused.
- [x] Refusals with reasons (portal, journal): overlaps with site pools, this
      site's networks or exports, another group's different range; pool full.
- [x] OpenVPN: `server` = first OpenVPN range with `ifconfig-noexec` on a
      device vpngw creates (`/32`), `ifconfig-push` with the range's mask,
      `push "route-gateway <first host>"` outside `server`, a `/32` route
      per session.
- [x] Firewall: `@pools` dynamic (site pools + group pools in use).
- [x] Unit tests (config, ipam, policy, core, radius).
- [x] Lab, 2026-12-21: on vpn-test and vpn-test3 all three protocols at
      once get addresses from the shared `10.250.0.0/18` and reach the other
      sites through the mesh; OpenVPN's `/32` comes and goes with the
      session. On vpn-test with `VPN_POOLS="10.250.0.0/20,
      openvpn=10.250.16.0/29 10.250.17.0/24, anyconnect=10.250.18.0/29"`
      the sixth OpenVPN session gets 10.250.17.2 (outside `server`, next hop
      10.250.17.1) with traffic both ways, the sixth AnyConnect session is
      refused ("address pool exhausted: 10.250.18.0/29" in the journal and
      in the client).
- [x] Lab, 2026-12-21: a group pool on vpn-test (a test group with
      `vpnPool: 10.241.0.0/24`, the scope mapping passing `vpnPool`): all
      three protocols get 10.241.0.x and reach vpn-test3 through the mesh;
      the range is in `@pools` while it has sessions and leaves with the
      last; the plain login takes it too; `vpnPool: 10.250.0.0/24` is
      refused with "the group pool 10.250.0.0/24 overlaps the site pool
      10.250.0.0/18" (journal and client). Portal sign-in without a browser:
      [test/e2e/authentik_login.py](../test/e2e/authentik_login.py).
- [ ] Later, with the user: OpenVPN on Windows and macOS with an address
      outside `server`; DCO.

### N2 — Routed sources

- [x] `ROUTED_SOURCES` setting (one list per node, IPv4 ranges /8 or
      longer), in Settings and on the Tunnels page next to the exports.
- [x] Node records carry pools in use (`p`), `TUNNEL_TRANSIT_SOURCES`
      (`ts`), `ROUTED_SOURCES` (`rs`); a change floods at once (group pools
      come and go with their sessions).
- [x] Source node: the userspace NAT towards a node is skipped both ways
      for the sources it lists.
- [x] Destination: `routed_src` accepted towards `local_nets` before any
      masquerade (counter `routed_kept`); VPN clients are masqueraded on
      every interface but the tunnels (`VPN_EGRESS_IFACE` and the silent
      no-NAT are gone); the internet is always translated.
- [x] Listed ranges other nodes announce are routed into their interfaces
      (main table, metric 7667, proto 118, flushed at start and stop);
      new connections from the LAN to VPN clients stay closed.
- [x] Problems on the Tunnels page: a listed range several nodes announce,
      a listed range nobody announces.
- [x] Panel hint: "LAN routers 10.210.0.0/24 need: … via <host address>
      (<interface>)".
- [x] Unit tests (mesh: NAT skipped both ways, others translated; firewall
      rules and routes; tunnels: routes, problems, LAN hints).
- [x] Lab, 2026-12-21: vpn-test has `VPN_POOLS=10.240.0.0/20`, vpn-test3
      and vpn-test4 `ROUTED_SOURCES="10.240.0.0/20 10.221.0.0/24"`.
      Branch host 10.221.0.10 (routed by vpn-test2) reaches dc
      10.210.0.10 and the LANs of vpn-test3 and vpn-test4 as 10.221.0.10
      (before vpn-test4 listed it: as 10.203.0.1); an
      AnyConnect client of vpn-test (10.240.0.2) reaches dc (via
      vpn-test4) and vpn-test3's LAN with its own address, vpn-test2's LAN
      (not listed there) as 10.201.0.1. A client of vpn-test3 (10.250.0.2,
      not listed) reaches its own LAN, dc and vpn-test4's LAN translated;
      with its own pool listed, its LAN and dc see 10.250.0.2 while
      1.1.1.1 still works (translated). The branch host's internet through
      the exits vpn-test3/vpn-test4 works (95.165.4.233). A connection from
      the dc network to 10.240.0.2 times out. Listing the shared default
      pool 10.250.0.0/18 shows the problem "several nodes announce the
      same addresses".

### U0 — UI frame

- [x] `web/` with Vue 3, TypeScript, Vite, Tailwind 4; omni's tokens
      (`web/src/theme.css`, from omni's `internal/ui/personal-ui/theme.css`)
      and utilities (btn, card, chip, mark-chip, tab-bar, data-table, input).
- [x] Shell: sidebar with sections (folded per browser; a folded section
      shows its counters) and problem counters per page, page header with
      state chips, tabs kept in `?tab=`, search (Ctrl+K) over pages; light
      and dark theme. Home and Problems read the live summary; the other
      pages say what they will hold and link to the classic page.
- [x] JSON API under `/api/` (`internal/admin/api.go`): `/api/session`,
      `/api/summary` and its SSE stream `/api/summary/stream`; the portal's
      cookie session, CSRF in `X-CSRF-Token`, JSON errors (401 with `login`,
      `reauth` for a stale admin sign-in). The UI is served at `/ui/`
      (`internal/ui`, `go:embed` with the `embedui` build tag) until U3
      replaces the classic pages; the classic panel links to it.
- [x] Node build stage in the Dockerfile; `make web`, `web-test`, `build`
      (`build-go` without the UI); Go tests build without the UI; npm runs in
      a container when Node is not installed.
- [x] Behind an Ingress: `TRUSTED_PROXIES` (`X-Forwarded-For`, rightmost
      untrusted address, for blocks, journal, sessions, `/metrics`),
      `PORTAL_HTTP_LISTEN` (plain HTTP portal; the portal's address is then
      `https://PORTAL_HOSTNAME`). Without SSO `/login` leads to the local
      sign-in, which returns to the page asked for.
- [x] Lab, 2026-12-21: on all four gateways `/ui/` sends to sign-in, the
      local sign-in returns to the page asked for, the assets are cached for
      good, `/api/summary` and its stream show 4/4 nodes, 3 links up, the
      pools and the problems (vpn-test: an endpoint the certificate does not
      cover); Home, Problems with its tabs and a page not moved yet render in
      both themes ([test/e2e/uishot.py](../test/e2e/uishot.py)). On
      vpn-test4 with `PORTAL_HTTP_LISTEN=:8080` and `TRUSTED_PROXIES` = the
      build host: plain HTTP answers (`/api/session`, `/healthz`), the
      portal's address becomes `https://vpn-test4.rhost.io`, a failed sign-in
      through the build host with `X-Forwarded-For: 198.51.100.1,
      203.0.113.77` is journaled from 203.0.113.77, one from vpn-test (not
      trusted) from 10.171.161.200; both settings reset afterwards.

### U1 — Access

Home, Problems, Sessions, Users and Journal move to `/ui/`; the classic pages
stay until U3. Users are addressed by name (`/admin/access/users/alice`).

- [x] API, sessions: `GET /api/sessions` (this node's live sessions with
      totals) and its stream; `GET /api/mesh/sessions` (every node's, and
      why a node could not answer); `GET /api/sessions/{ip}` (the check:
      the session, its firewall entry, where its traffic goes, `?dst=` for
      another address); `POST /api/sessions/{ip}/disconnect`.
- [x] API, users: `GET /api/users` (status, VPN groups, IdP check, live
      sessions, traffic 24 h and 30 days); `GET /api/users/{name}` (identity,
      logins with their networks and routing, live sessions);
      `/traffic` (48 hours by hour, 30 days by day, empty buckets filled);
      `/sessions` (history); `POST /api/users/{name}/revoke`,
      `POST /api/users/revalidate`.
- [x] API, journal: `GET /api/journal` (filters user, event, protocol,
      text, from, to; pages by `before`; the event prefixes and protocols
      for the filters) and `GET /api/journal.csv`.
- [x] Home: this node's traffic (rate now, 48 hours by hour, from the
      traffic table of all users), the nodes of the mesh up or down with
      their sessions, pools; `GET /api/traffic`.
- [x] Problems: users whose IdP checks fail (Users), profile warnings
      (Users).
- [x] UI parts: a sortable table, a confirmation dialog, notices after an
      action, a traffic chart, a sign-in again when an action needs a recent
      one.
- [x] Sessions page: tab *This node* (live, filters user and protocol kept
      in the address, totals, Check / Disconnect / Disconnect user), tab
      *Mesh* (every node's sessions, nodes that did not answer); a session
      page with the check.
- [x] Users page (search, revalidate all) and a user page with tabs
      overview, networks, traffic, sessions, activity.
- [x] Journal page: filters in the address, older/newest, CSV, a user links
      to their page.
- [x] Search (Ctrl+K): users by name or e-mail, sessions by address or user.
- [x] Tests: API (auth, CSRF, sessions, users, journal, traffic buckets),
      UI helpers (vitest).
- [x] Lab, 2026-12-21: on all four gateways. An AnyConnect client of
      vpn-test3 (10.250.0.2) shows on its Sessions page live, with the
      check (firewall entry and mark, every network: this site's, behind
      vpn-test2/vpn-test4, the internet, a requested 10.203.0.10 via
      vpn-test4), on the Mesh tab of vpn-test, and in Home's node list of
      vpn-test (within the 30 s of a node record). Disconnect without the
      CSRF header is refused, with it the session ends and is journaled;
      revoke of testuser on vpn-test3 turns it revoked, the next portal
      sign-in issues a new password. Users, a user's tabs (networks with
      the mesh paths, traffic, sessions, activity), Journal and Home render
      in both themes ([test/e2e/uishot.py](../test/e2e/uishot.py)).

### U2 — Mesh

Map, Nodes, Links, Networks and Trace move to `/ui/mesh/…`; the classic
Tunnels and Mesh pages stay until U3. Nodes are addressed by name
(`/ui/mesh/nodes/vpn-test3`). The API never returns a PSK or a private key.

- [x] API, map: `GET /api/mesh/map` and its stream, `PUT
      /api/mesh/positions`; a link's last hour `GET
      /api/mesh/links/history?node=`; a session's ways `GET
      /api/mesh/paths?node=&addr=`; Trace `GET /api/mesh/subjects?node=`,
      `GET /api/mesh/trace?node=&dst=&login=|host=`.
- [x] API, nodes: `GET /api/mesh/nodes` (every node from the records: path,
      cost, exports with what they mean here, pools, routed hosts, routed
      sources, ACL, links, endpoints, version, record age, traffic with it,
      its panel); `GET /api/mesh/self` (state, key and where it comes from,
      overlay address, listen, public endpoints, transit, exports, ACL,
      routed sources and what LAN routers need, transit sources and their
      exit, each value's origin: environment or panel); `PUT
      /api/mesh/self/exports`, `PUT /api/mesh/self/transit-gateway`, `POST
      /api/mesh/self/regenerate-key`, `POST /api/mesh/self/restart`.
- [x] Node records carry the node's panel address (`w`, `PORTAL_URL` of
      that node), so a node page links to its panel.
- [x] API, links: `GET /api/mesh/links` (this node's neighbours with live
      state, endpoints, RTT/loss, path MTU, reconnects, traffic; refused
      connections; invitations; whether this node can invite; join error);
      `POST /api/mesh/invites`, `DELETE /api/mesh/invites/{key}`, `POST
      /api/mesh/join`; by hand: `PUT /api/mesh/links/{name}`, `DELETE
      /api/mesh/links/{name}`, `POST /api/mesh/links/{name}/toggle`, `GET
      /api/mesh/links/{name}/remote`.
- [x] API, networks: `GET /api/mesh/networks` (every network of the mesh:
      who offers it and what each offer means here, exit order with clients
      per exit, the rule, the routed sources each exporter keeps and whether
      this node's clients arrive routed or translated); exit rules `PUT
      /api/mesh/policy`, rules of groups with their problems.
- [x] Problems: path MTU below the link MTU, the tunnel node's error, the
      join error (Links); rule problems of the gateway and of groups, a
      transit exit that is missing (Networks).
- [x] Map page: the map (nodes, links with RTT and traffic, networks, users
      around their node, drag to place), a side panel for a node, a link
      (last hour), a network, a user (ways, traffic by exit); toggles kept
      in the browser; the geometry in `web/src/lib/meshmap.ts` with tests.
- [x] Nodes page (table) and a node page with tabs overview, networks,
      links, sessions; for this node also its settings (exports, ACL,
      routed sources with the LAN hint, transit exit, key, restart).
- [x] Links page: neighbours, join (a join string first: invite, join),
      refused connections with "add as link", add or edit by hand under
      Advanced, the other side's settings.
- [x] Networks page: tabs networks (every network, its offers, NAT or
      routed), exits (the order and clients per exit), rules (this
      gateway's rules, the groups' rules).
- [x] Trace page: from node, client, destination in the address; the
      result (verdict, exits, the steps, delivery at the exit) with the way
      on the map; Trace from a session, a user, a network.
- [x] Search (Ctrl+K): nodes by name or overlay address, networks by
      prefix or an address inside.
- [x] Tests: API (auth, CSRF, no secrets, validation), UI helpers (vitest).
- [x] Lab, 2026-12-21: on all four gateways. Every node's record carries
      its panel, node pages link to it. Networks on vpn-test: its pool
      10.240.0.0/20 arrives routed at vpn-test3 and vpn-test4 (they list it),
      NAT at vpn-test2; on vpn-test2 (pool 10.250.0.0/18, routed hosts
      10.221.0.0/24) partly routed at vpn-test3 and vpn-test4. An AnyConnect
      client of vpn-test (10.240.0.2) shows on the map of vpn-test, its ways
      are asked from vpn-test3's panel through the mesh (10.210.0.0/24 via
      vpn-test4, then vpn-test3), Exits count it per exit; a trace of
      superadmin to 10.210.0.10 from vpn-test3's panel is delivered by
      vpn-test4, one of the routed host 10.221.0.10 of vpn-test2 to the
      internet leaves through vpn-test3 (TUNNEL_TRANSIT_GATEWAY). An
      invitation made and revoked through the API, a damaged join string
      refused with its reason; no PSK in any answer. Map, Nodes, a node page
      and its settings, Links, Networks with its tabs and Trace render in
      both themes ([test/e2e/uishot.py](../test/e2e/uishot.py)). The group
      rule `0.0.0.0/0 pin LATPROXY4` (vpn-inet-lat, vpn-proxy) shows as a
      problem of Networks: no such node in the lab.

### N3 — NAT in the UI

Every place that tells where traffic goes also tells **with which source
address it arrives** ("seen as"), hop by hop, and what the far LAN needs for
the replies. The source of truth is the node that translates: the ingress
node knows its own NAT, the exit node answers for its masquerade from its
live firewall sets (`routed_src`, `local_nets`), not from records. The
translations, as in [addressing.md](addressing.md#why):

1. destination: the domain proxy's DNAT from `VPN_DOMAIN_POOL` to the real
   address (ingress);
2. ingress → another node: userspace NAT to the ingress node's overlay
   address, unless that node lists the source in `ROUTED_SOURCES`;
3. at the delivering node: masquerade to its address on the outgoing
   interface, unless the source (as it arrives) is in its `routed_src` and
   the destination in its `local_nets`; the internet always;
4. delivered by the ingress node itself (its own LAN, host routes): the same
   rule with its own `ROUTED_SOURCES`; routed hosts to the internet through
   the host's default gateway: not translated by vpngw (the host or an
   upstream router must).

- [x] Model (`internal/tunnels`): `Translation{Node, Kind (dnat, overlay,
      masquerade, routed, none), From, To, Why}` and `SeenAs` (the address
      the destination sees, or the range for a client without a session).
      The source of a trace: the live session's address when the login has
      one at the ingress node, else the pool it would get (group pool, else
      site pool, per protocol when they differ: one line per protocol); a
      routed host: its own address.
- [x] The deliver query carries the source as it arrives (`src`) and
      answers with the masquerade address (the host's address towards the
      destination: interface and `prefsrc` of the route, a `HostSource`
      hook in `tunnels.Manager` like `HostRoute`), whether the source is
      kept (`routed_src` × `local_nets`), and, when kept, whether this node
      routes the source back into the ingress node's interface (its source
      routes) and what the LAN routers need ("10.240.0.0/20 via
      10.210.0.1").
- [x] Trace (`localTrace` and the API): `translations` and `seen_as` for a
      destination; for every way of a client (`ways`, no destination) a
      `seen_as` per route. Unit tests for each row of the table above
      (listed and not listed, own LAN, another node's network, internet,
      routed host to the internet via the host, domain proxy).
- [x] Session check (`check.go`, `/api/sessions/{ip}`): each destination
      row gets `seen_as` and its translations from the same code (the
      session's real address; another node's delivery asked through the
      mesh with a short timeout, "not asked: …" when it does not answer).
- [x] Networks: a mesh query `nat` that a node answers with, per export,
      the outgoing interface and the address it masquerades to, its
      `ROUTED_SOURCES`, the LAN routes they need and whether its return
      routes exist; `GET /api/mesh/networks?nat=1` asks every node in
      parallel (errors per node, as `MeshSessions`). The Networks page shows
      per offer "this node's clients are seen as 10.240.0.2 (routed)" or
      "as 10.201.0.1 (masquerade at vpn-test2)" and, for routed offers, the
      return route the exporter's LAN needs; the internet notes that an
      upstream router may translate again.
- [x] Groups page (Access → Groups, `/ui/access/groups/{name}`), from the
      groups of users with a VPN password (`AvailableLogins`): per group its
      networks (`vpnRoutes`), pool (`vpnPool`, else the site pools), DNS,
      `vpnGateway`/`vpnPolicy`, domains, members, problems (the users'
      login problems and rule problems of that group); a Networks tab: for
      each network the exit and how its clients are seen there. API `GET
      /api/groups`, `GET /api/groups/{name}`.
- [x] What-if (on a group page and on Trace): `user@group` or a group alone
      and a destination: allowed or not (which `vpnRoutes` entry), the
      exit, the translations, seen as. A group without a member here is
      traced from its claims as last seen (stored with the users); none
      known: say so.
- [x] UI: a translation chain component ("10.240.0.2 → 10.255.74.37 NAT at
      vpn-test → 10.201.0.1 masquerade at vpn-test2", a routed hop marked as
      kept) used by Trace, the session page, Networks and the group pages;
      on the Map, a selected user's or trace's way labels the address on
      each hop. vitest for the chain text.
- [x] Problems (Networks): a routed offer whose delivering node has no
      route back into the ingress node's interface for the source. Replies
      to the client's own connections follow the conntrack mark anyway; the
      route matters for connections from the LAN to the sources. From the
      records (another node announces the same addresses) on Problems, and
      from the nodes' answers on Networks.
- [x] Docs: [addressing.md](addressing.md) (Trace and pages, done),
      [tunnels.md](tunnels.md) (how to read "seen as").
- [x] Lab: the address each page claims equals what the server sees —
      whoami's `RemoteAddr` at 10.201.0.10, 10.202.0.10, 10.203.0.10 and dc
      10.210.0.10, from: an AnyConnect client of vpn-test (pool
      10.240.0.0/20: routed at vpn-test3/vpn-test4, masquerade at
      vpn-test2), a client of vpn-test3 (10.250.0.0/18, not listed: its own
      LAN and dc masqueraded), the branch host 10.221.0.10 of vpn-test2
      (routed at vpn-test3/vpn-test4; its internet via vpn-test3,
      translated); Trace, the session page, Networks and a group page all
      agree with it. A group what-if for testuser@vpn-lat.
      Done 2026-12-21: whoami agreed with the session page, Trace and
      Networks everywhere — the AnyConnect client 10.240.0.2 of vpn-test is
      seen as itself at 10.202.0.10, 10.203.0.10 and dc 10.210.0.10 and as
      10.201.0.1 at vpn-test2 (NAT to 10.255.74.37 into the mesh); a client
      10.250.0.2 of vpn-test3 as 10.202.0.1 and 10.210.0.1 (its own LANs)
      and 10.201.0.1 / 10.203.0.1 (NAT at vpn-test3, then masquerade); the
      branch host 10.221.0.31 as itself at vpn-test3/vpn-test4 and the dc,
      its internet masqueraded at vpn-test3 (10.171.161.202). Networks
      `?nat=1` names the LAN routes ("10.240.0.0/20 via 10.210.0.1"); no
      false return problems. The group pages list vpn-lat, vpn-proxy and
      the rest from the users' claims; the what-if testuser@vpn-lat to
      10.201.0.10 is blocked (not in its vpnRoutes), @vpn-inet-lat to the
      internet is dropped (no node LATPROXY4). Trace, the session page,
      Networks and the group pages render in both themes.

### U3 — The rest

Services, Firewall, Settings and Configs move to the new UI, then the user
portal and the sign-in pages; the Go templates, htmx and every classic
`/admin` handler go. Nothing is deployed outside the lab: no redirects or
old URLs are kept.

- [x] URL layout: the SPA is served at `/` from `internal/ui`: the user
      portal at `/`, sign-in at `/login` (and `/login/local`), the panel
      under `/admin/` (`ui.Panel`); unknown paths get the SPA, which shows
      its own "not found"; `/assets/…` is immutable and a missing asset is a
      404. Plain Go handlers stay for downloads (`/download/{kind}`,
      `/clients/…`, `/dl/{token}`), `/oidc/login`, `/oidc/callback`,
      `/oidc/backchannel-logout`, `POST /logout`, `/mesh/invite|join`. The
      node records carry `PortalURL()/admin/` as the panel's address.
- [x] API, services: `GET /api/services` (daemons with pid, uptime,
      restarts, last exit, recent output; IdP, database, certificate with
      the endpoints it does not cover), `POST /api/services/{name}/restart`,
      `POST /api/certificate` (multipart, fields or files; refused when key
      and certificate do not match).
- [x] API, firewall: `GET /api/firewall` (counters with labels, blocks
      with their end, exits' gateways, sessions missing in the firewall),
      `GET /api/firewall/ruleset`, `POST /api/firewall/unblock` (404 when
      not blocked).
- [x] API, settings: `GET /api/settings` (sections, per key title, kind,
      choices, value — blank for secrets —, default, origin env / panel /
      default, the panel's value under an env one, restart gateway / part,
      problem; `pending` keys and `can_restart`), `PUT /api/settings`
      (`{set, reset}` validated as a whole, 400 with per-key `fields`, env
      keys refused), `POST /api/restart` (the process exits with 75 and the
      restart policy brings it back; 501 without the hook).
- [x] API, configs: list, detail (generated, effective, diff as lines),
      `PUT` (1 MiB, CRLF normalised, equal to the generated one = no
      override; restarts its daemon), `DELETE` (back to generated).
- [x] Services, Firewall (counters, blocks, ruleset on demand with search),
      Settings (a tab per section and Advanced with the configs; the
      variable name and its origin chip under each title; env keys
      read-only; secrets write-only; a sticky save bar; a restart bar;
      `?key=` highlights, `?q=` filters; a guard against leaving unsaved
      changes) and the config page (editor, diff, generated). Ctrl+K finds
      settings by key and title.
- [x] User portal (no sidebar): credentials (login, password shown on
      demand from `GET /api/me/password`, reissue), connect (per protocol
      and platform: downloads, client installers, the old
      `instructions.html` as `ConnectGuide`), active connections with
      disconnect, my networks per login. API `GET /api/me`, `POST
      /api/me/password`, `POST /api/me/sessions/{ip}/disconnect` (own
      sessions only); the password is never in `/api/me`.
- [x] Sign-in: `/login` (SSO first, the local administrator under it at
      `/login/local`, `POST /api/login` with JSON), `GET /api/login` (VPN
      or tunnel-only, IdP reachable, node, signed in, the last error).
      A callback error is not put in the URL: it goes into a short-lived
      HttpOnly cookie, the callback redirects to `/login?error=1` and the
      page reads the reason once from `GET /api/login`. Sign-out goes to
      `/login?signed_out=1` (also the IdP's post-logout URL with
      `OIDC_LOGOUT=idp`). `return` brings the user back to the page asked
      for; a non-admin on `/admin/…` sees "denied".
- [x] Removal: `templates/web`, `portal.Render` and the page types, the
      classic handlers of `internal/admin` (what is left of `settings.go`,
      `tunnels.go`, `mesh.go` is now `traffic.go`, `routing.go`,
      `json.go`), `MovingView`, the `classic` links; the page tests
      replaced by API tests. `templates/` holds only the daemon configs.
- [x] e2e: `e2e.py`, `portal.py`, `portal_login.py`, `authentik_login.py`
      and `uishot.py` on the JSON API and the new paths; `tunnel_ip` takes
      the whole address. The lab helper
      [deploy/lab/api.sh](../deploy/lab/api.sh) (`labapi METHOD PATH
      [JSON]`) is in [deploy/lab/README.md](../deploy/lab/README.md).
- [x] Tests: admin API (settings incl. env keys, secrets and a recent
      sign-in, configs, certificate mismatch, unblock, services), portal
      (local sign-in and its block, the error shown once, without SSO,
      `/api/me` and the password with and without CSRF), `ui` (the SPA and
      its assets), setting titles; vitest for settings, portal and search
      helpers (35 tests).
- [x] Docs: README (layout, development), mesh, tunnels, addressing,
      authentik (post-logout URL `/login?signed_out=1`), the lab README.
- [x] Lab, 2026-12-21 (ac71afc): `/`, `/login`, `/admin/…` 200 on all four
      gateways, `/assets/x` 404; every panel page and the portal
      screenshotted in both themes (vpn-test, vpn-test2 dark; vpn-test3,
      vpn-test4 light) without page errors. A settings change refused per
      key, `PORTAL_HTTP_LISTEN` set → pending → `POST /api/restart` →
      the container back (RestartCount 1) with the listener up → reset and
      restarted again. charon restarted from Services on vpn-test2 (only
      it). `openvpn.conf` overridden on vpn-test (OpenVPN restarted, diff
      shown) and reset. vpn-test4: ten wrong local sign-ins → 429, the
      block in `/api/firewall`, unblocked (a second unblock is a 404),
      sign-in answers 401 again. testuser through Authentik without a
      browser: `/api/me` (three logins), the password from
      `/api/me/password` and not in `/api/me`, ovpn, swanctl,
      mobileconfig, sswan and ps1 downloaded; OpenVPN, AnyConnect and IKEv2
      connect as `testuser@vpn-lat` (10.240.0.4–6), reach 10.6.20.254
      through the mesh, show in `/api/me` and are disconnected from the
      portal. The binary holds no template (`hx-post`, `htmx.org`,
      `{{template`, `base.html`: none).

### A — Automatic by default

Inventory (2026-12-21): what an operator makes, copies or keeps in step
today, and what A does with it.

| Value | Today | After A |
|---|---|---|
| `MASTER_KEY` | generated in `DATA_DIR` | as now; `MASTER_KEY_FILE` for a Secret |
| node key (`TUNNEL_PRIVATE_KEY`) | generated, kept in the database; a new key has to be given to every neighbour by hand | as now; a new key is handed to the neighbours over the links themselves |
| per-link PSK | generated by the invitation | as now |
| `TUNNEL_PSK` | default PSK for neighbours added by hand | override only (empty works: the keys authenticate the link) |
| `TUNNEL_PEER_*`, `TUNNEL_JOIN` | declarative neighbours and join | as now |
| `TUNNEL_ADDRESS` | derived from the key (10.255.x.y, 16 bits); a clash refuses the join: "set TUNNEL_ADDRESS there" | derived once and kept (a new key keeps it); a clash moves one of the two nodes to a free address by itself |
| `TUNNEL_LISTEN` | empty: the node does not accept links and cannot invite | `0.0.0.0:444` (udp) by default, `off` turns it off |
| `TUNNEL_MTU` | 1320 ceiling; the path MTU search lowers it per link, again after every restart; the panel asks to lower `TUNNEL_MTU` on both sides | ceiling as now; the size found is kept per neighbour and used from the start; no problem raised for it |
| `TUNNEL_PUBLIC_ENDPOINTS` | `VPN_HOSTNAME` with the listen ports | as now, shown as automatic |
| OpenVPN CA, server certificate, tls-crypt-v2 server key, auth-token key, DH | generated in `DATA_DIR`; the server certificate is renewed only when OpenVPN starts | renewed also while it runs (checked daily, 30 days before expiry) |
| RADIUS secret (ocserv, strongSwan ↔ vpngw) | random at every start | as now |
| `ocserv.conf`, `openvpn.conf`, `strongswan.conf`, radiusclient | generated; overridden under *Settings → Advanced* with a diff and a way back (U3) | as now; an override saved against an older generated config is a problem |
| portal / IKEv2 certificate | file, ACME or self-signed | out of scope (the deployment's job) |
| `PORTAL_HOSTNAME`, `EMERGENCY_USER`, `EMERGENCY_PASS`, OIDC client | required, set by the operator | as now: names and credentials the operator must know |

- [x] A1 Listen by default: `TUNNEL_LISTEN` defaults to `0.0.0.0:444`,
      `off` (or `none`) turns it off; the node runs without neighbours so
      it can be invited at once. Docs and the compose examples drop the
      setting.
- [x] A2 Overlay address: the derived address is kept in the database on
      first use (it no longer follows the key). A node that sees another
      node announce the same address moves itself when its key sorts higher
      (the next candidate of its key), keeps the new address, logs it and
      reconnects; `TUNNEL_ADDRESS` set by hand never moves, a clash with it
      stays a problem. The join no longer refuses a clash: the joining node
      moves first.
- [x] A3 Path MTU kept: the size each link's search found is stored per
      neighbour (key) and the next link to it starts there (confirmed and
      grown as now); the "lower `TUNNEL_MTU` on both sides" problem goes,
      the link shows *path MTU (found)*.
- [x] A4 Key rotation over the links: *Nodes → this node → New key* sends
      each neighbour that is up the new public key (`rekey` query, proved
      with the link's PSK); the neighbour replaces the stored key of a
      neighbour from the database and answers; then the node restarts with
      the new key. Neighbours that are down or declared in their
      environment (`TUNNEL_PEER_*_PUBLIC_KEY`) are listed before the change,
      with what to do there.
- [x] A5 OpenVPN server certificate renewed while running: a daily check
      reissues it 30 days before expiry (or when the CA or `VPN_HOSTNAME`
      changed) and restarts OpenVPN.
- [x] A6 Stale overrides: an override stores the generated config it was
      made against; when the generated config changes later (a setting,
      a new version), *Problems* and the config's page say so, with the
      difference between the old and the new generated config.
- [x] A7 Where a value comes from: settings show *automatic* with the
      value in use for derived ones (overlay address, node key → its
      public key, public endpoints, `VPN_HOSTNAME`, node name, IKEv2
      identity), besides environment, file, panel and default. Every secret
      setting can be read from a file: `<KEY>_FILE` (a Kubernetes Secret,
      a Docker secret); the variable itself wins.
- [x] A8 Export: *Settings → Advanced → Export* gives a `.env` of every
      value not at its default and the neighbours from the database as
      `TUNNEL_PEER_*`; secrets (node key, PSKs, OIDC secret, …) only when
      asked, and the export is journalled.
- [x] Tests for every automatic path and every override; docs say what is
      automatic and how to override it; checked on the lab (2026-12-21):
      `TUNNEL_LISTEN` reset to the default on all four nodes, links up.
      vpn-test4 given vpn-test3's address by hand: vpn-test3 moved to a
      free one within 12 s (journal), branch → dc and → vpn-test3's LAN
      kept working; vpn-test4 back to automatic. UDP from vpn-test3 above
      1100 bytes dropped on vpn-test4: vpn-test3 found 1045, and after a
      restart its link used 1045 one second after connecting; rule
      removed. New key on vpn-test and on vpn-test3: every neighbour took
      it over its link, links back within a second, one record per node,
      `gp-vpn-test*` names kept, branch-host reached vpn-test3's LAN.
      openvpn.conf overridden on vpn-test4, `OPENVPN_MTU` changed: *older
      than generated*, the problem and the difference shown; kept, then
      reset. Settings show *automatic* for node name, IKEv2 identity, node
      key, overlay address, public endpoints, master key; the export of
      vpn-test2 lists its settings and neighbours, `docker compose`
      reads it as an `env_file`.

### K — Kubernetes

The test cluster (2026-12-21): Talos 1.14, Kubernetes 1.37, Cilium with
kube-proxy replacement, VXLAN (pod MTU 1450 between nodes), iptables
masquerading of pod addresses, BGP control plane announcing `LoadBalancer`
addresses of the `int` pool (10.172.161.16/28) to a router on each node.
ingress-nginx (class `int`, 10.172.161.17) runs in the pod network, so the
nodes' ports 80, 443, 500, 4500, 1194 and 444 are free for `hostNetwork`.
The kernel has nftables, NAT, XFRM, ESP and TUN built in; `/dev/net/tun`
exists; `ip_forward=1`, FORWARD policy ACCEPT, the Talos table `inet talos`
is empty. Policy rules on the nodes: 9 (fwmark 0x200/0xf00), 100, 1000,
32766. There is no DNS for new names under the lab's domain: the lab uses
the load balancer's address (endpoints) and pinned names in the clients.

- [x] K1 Manifests in `deploy/k8s` (kustomize, `kubectl apply -k`):
      `base/` — Namespace with Pod Security `privileged`; Deployment with
      one replica, `strategy: Recreate`, privileged container, settings from
      a ConfigMap and secrets as files (`<KEY>_FILE` from a Secret volume),
      the certificate from a TLS Secret (`TLS_CERT_FILE`, `TLS_KEY_FILE`),
      `/data` on a PersistentVolumeClaim, liveness and readiness by
      `vpngw healthcheck`; one `LoadBalancer` Service with TCP and UDP
      (443/tcp, 443/udp, 500/udp, 4500/udp, 1194/udp, 444/udp),
      `externalTrafficPolicy: Local`; a ClusterIP Service for the plain HTTP
      portal (`PORTAL_HTTP_LISTEN`) and an Ingress for the portal and the
      panel, `TRUSTED_PROXIES` the pod range. `hostnetwork/` — the same
      with `hostNetwork: true` and `dnsPolicy: ClusterFirstWithHostNet`.
      `deploy/k8s/README.md`: what to edit, what each overlay is for, the
      limits from [addressing.md](addressing.md#kubernetes).
- [x] K2 Lab: `deploy/k8s/lab/` — an overlay for the test cluster (the
      pool label and a fixed address from the `int` pool, `/data` on a host
      path with the pod pinned to a worker: no StorageClass there) and
      `deploy.sh`: builds the image, pushes `crashntech/vpngw:dev-<commit>`
      (never the `v*` tags), makes the Secrets from the lab's emergency
      credentials and certificate without printing them, applies, waits.
      The gateway `vpn-k8s` joins the lab mesh in its panel, like the
      others.
- [x] K3 Pod network on the cluster: AnyConnect, OpenVPN and IKEv2 (NAT-T)
      through the load balancer from a lab client container, sessions and
      the journal show the client's own address; the portal and the panel
      through the Ingress (journal: the client's address from
      `X-Forwarded-For`); mesh links to the lab both ways (the outgoing one
      leaves through the node's masquerading); the gateway as a source of
      routed traffic: vpn-test3 and vpn-test4 list its pool and the dc sees
      its clients' own addresses; a restart keeps the node key, overlay
      address and pools (`/data`).
- [x] K4 `hostNetwork` on the cluster: the same checks; vpngw's table,
      rules 15010–15999 and marks beside Cilium's (pods on the node keep
      working, Cilium's health stays green, vpngw's stop leaves Cilium's
      rules alone); as a destination of routed sources: a LAN host on the
      lab network (a macvlan container) exported by `vpn-k8s` with
      vpn-test's pool listed in `ROUTED_SOURCES`, its route back to the
      node the pod is pinned to (the lab router is not ours, so the route
      to the load balancer address announced by BGP is described, not
      checked); the portal through the Ingress from the host network
      (`TRUSTED_PROXIES` covers what the gateway sees then).
- [x] K5 What the checks find is fixed in vpngw (tests), and
      [addressing.md](addressing.md#kubernetes) says what was checked and
      how; the lab notes say how to roll out and check `vpn-k8s`.
      Found and fixed: Kubernetes service link variables were taken for
      misspelt settings (the manifests also turn them off); OpenVPN's
      persistent tun device stayed in the node's namespace after a stop.
      Checked on the cluster (2026-12-21), see
      [addressing.md](addressing.md#checked-on-a-cluster). `vpn-k8s` stays
      in the lab mesh with `hostNetwork`, exporting the LAN host
      10.171.161.210 (on vpn-test2) with vpn-test's pool routed.

### H — Helm chart

The manifests of K as a Helm chart, the only way to deploy into Kubernetes
(the kustomize base and its components go away, decided 2026-12-22). Published
from CI for every version tag as `oci://ghcr.io/crash-tech/charts/vpngw`
(the tag `vX.Y.Z` gives the chart `X.Y.Z`, decided 2026-12-22); a release is
`make image` pushed as `crashntech/vpngw:vX.Y.Z`, then the tag: the job
publishes nothing without that image. The push is tried again (GHCR may not
serve a manifest at once after it is pushed, and helm reads it back before
tagging it); a tag whose publication failed is published by running the
workflow by hand (*Run workflow*, `tag: vX.Y.Z`). Also used from the repository
(`helm install vpngw deploy/k8s/vpngw`). The chart's `appVersion` is the release of the
image it is made for (v0.1.0, 2026-12-22, the first with the chart; v0.2.0,
2026-12-22, with the countries and the detailed map; v0.2.1,
2026-12-22, Go 1.27.5 and the dependencies with security fixes, the first
chart in the registry; v0.2.2, 2026-12-22, OpenVPN's port of the Service
from `OPENVPN_PORT` and `OPENVPN_PROTO`; now v0.2.3, 2026-12-22, every node
of the mesh links with every other by itself, no single point of failure).

- [x] H1 Chart `deploy/k8s/vpngw`: the same objects as K1 (Deployment with
      one replica, `Recreate`, privileged, `enableServiceLinks: false`,
      probes by `vpngw healthcheck`; the `LoadBalancer` Service with TCP and
      UDP, `externalTrafficPolicy: Local`; the portal Service and the
      Ingress; `/data` on a claim). Values: `config` (settings, the names of
      the `.env`) into a ConfigMap; `secrets` into a Secret read as
      `<KEY>_FILE`, or an existing Secret with its keys named;
      `EMERGENCY_PASS` made by the chart when not given and kept across
      upgrades; `tls.secretName` (an existing TLS Secret) or
      `tls.certManager` (a cert-manager `Certificate` for both names), or
      neither (the gateway's own certificate in `/data`, the controller's
      default on the Ingress); `hostNetwork`; `persistence` (a claim kept
      on uninstall, an existing claim, a host path, or none); Service and
      Ingress annotations and labels, scheduling, resources. The Ingress
      host is `PORTAL_HOSTNAME`; the chart refuses an Ingress with
      `VPN_HOSTNAME` empty or equal to it. A change of the settings or
      secrets restarts the pod; a renewed certificate does not.
- [x] H2 Checks: `make chart` (`helm lint` and `helm template` with the
      values in `ci/`), the same in CI.
- [x] H3 Lab: `deploy/k8s/lab/values.yaml` and `deploy.sh` with
      `helm upgrade --install` (`host` sets `hostNetwork`); `vpn-k8s` moved
      from the kustomize objects to the release keeping `/data`, its node
      key and its links.
- [x] H4 Docs: the chart's README (values, the requirements of
      [addressing.md](addressing.md#kubernetes)), the lab notes.
- [x] H5 OpenVPN over TCP or on another port (2026-12-22): the Service and
      the pod take OpenVPN's port and protocol from `OPENVPN_PORT` and
      `OPENVPN_PROTO` of `config` (1194/udp before, whatever they said);
      the chart refuses a protocol other than udp or tcp and a port the
      gateway uses for something else; `ci/openvpn-tcp-values.yaml`.


### M — Detailed map

Asked by the user (2026-12-22): the map tells more and reads easier. Decided
with the user: countries from DB-IP's free country database, downloaded by
the node; a link's load is its traffic per direction and, when the capacity
is known, the share of it; nodes become cards; users are chips folded into
one bubble when a node has many.

- [x] M1 Countries: `internal/geoip` reads an mmdb file
      (`oschwald/maxminddb-golang`). Automatic: the node downloads DB-IP's
      *IP to Country Lite* (CC BY 4.0) into `DATA_DIR/geoip/` when it is
      missing or older than 35 days (this month's file, the last month's if
      not out yet; a day between tries after a failure, a journal line on
      failure). `GEOIP_DB`: a path to an mmdb file of one's own (DB-IP or
      MaxMind country/city, it is not downloaded then), `off` to turn
      countries off. Private, shared and special addresses have no country
      ("private"). Only the node serving the panel looks addresses up.
      Wherever a flag is shown, the map's footer credits DB-IP.
- [x] M2 Nodes: the map gives each node its public endpoints (from its
      record), the address it is seen from (the remote address of this
      node's active link with it; else the endpoint's host resolved here,
      cached), its country (`NODE_COUNTRY` in its record when set by hand,
      else from that address) and what is behind it: networks it offers,
      its client pools, its routed hosts, the internet exit; the sources it
      takes untranslated in the side panel. The node is drawn as a card:
      flag, name, sessions, public address, then a row per own range;
      networks several nodes offer stay boxes between them.
- [x] M3 Links: traffic per direction (live for this node's links, from
      the records for the others) in bit/s; `TUNNEL_BANDWIDTH` (`1G`,
      `100M/20M` for down/up, in the record) gives a link's capacity per
      direction: the sender's up against the receiver's down. Each
      direction is a lane with a flow that moves its way, its width by
      traffic; the label: round trip, ↑/↓ traffic, the load in % when the
      capacity is known (amber from 70 %, red from 90 %).
- [x] M4 Users: sessions carry what the user may reach and the country of
      their own address. Up to six per node as chips (flag, name, VPN
      address), more as one bubble with the count that opens on a click.
      The tooltip and the side panel: own address with country, VPN
      address, protocol, the networks they may reach (selectable); a
      selected user lights those networks and dims the rest.
- [x] M5 Geometry for cards: placement of nodes, networks and users with
      card sizes, zoom (Ctrl + wheel or a pinch, buttons) and pan, *Fit*;
      link labels only where they cover no card, network or other label.
      *Networks* off gives compact cards (no *Details* toggle: one switch
      is enough). Tests in `meshmap.test.ts`.
- [x] M6 Docs (mesh.md: the map; settings), tests, the lab (2026-12-22):
      DB-IP's server is out of reach from the lab's network (the download
      stops after 16 KiB), so every node took the database from the
      jsDelivr mirror (built 2026-06-01) after 90 s; flags of the lab nodes
      by `NODE_COUNTRY` (their addresses are private: vpn-test LV,
      vpn-test2 DE, vpn-test3 NL, vpn-test4 FI, set in the panels), the
      country of a client's public address in unit tests (the lab's
      clients come from private addresses); `TUNNEL_BANDWIDTH` 100M on
      vpn-test and 1G/200M on vpn-test3, an AnyConnect client on vpn-test
      downloading from vpn-test3's LAN: ~200 Mbit/s vpn-test3 → vpn-test,
      shown red at ~200 %, the other way 2 Mbit/s, the link panel with
      both directions; the user's chip, what they may reach lit, their
      ways and NAT labels.

### M+ — Map follow-ups

Asked by the user (2026-12-22): the map opened too large (it took the
whole screen), and a user's traffic should show and be kept in history.

- [x] Scale: *Fit* and the first view never magnify (one unit a pixel at
      most); the map's height follows what is drawn, at most the window
      below it.
- [x] Traffic now on the user chips (↓/↑, "idle"), and in the user panel.
- [x] History: per-minute buckets next to the hourly and daily ones
      (minutes kept two days); query `traffic` between nodes;
      `/api/users/{name}/traffic` sums every node's (`nodes`, `errors`); the
      map's user panel (last hour by minute, 24 h, 30 days) and the user
      page's *Traffic* tab (last hour, 48 h, 30 days, a row per node).
