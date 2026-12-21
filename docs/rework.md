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
| U3 | The rest | Services, Firewall, Settings, Configs, user portal, sign-in; templates and htmx removed |
| K | Kubernetes | manifest example in `deploy/k8s` (Deployment with and without `hostNetwork`, LoadBalancer Service for the VPN, Ingress for the portal), checked on a cluster with Cilium and its BGP control plane against [addressing.md](addressing.md#kubernetes) |

vpngw runs both on plain hosts (Docker, host network) and in Kubernetes, with
the limits listed in [addressing.md](addressing.md#kubernetes).

Each stage: tests, docs in the same commit, rollout to the lab and a check
there.

## Tasks

Done so far (2026-12-21): the plan, [addressing.md](addressing.md); N1;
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

- [ ] `ROUTED_SOURCES` setting (one list per node).
- [ ] Node records carry pools in use, `TUNNEL_TRANSIT_SOURCES`,
      `ROUTED_SOURCES`.
- [ ] Source node: skip the userspace NAT towards a node for the sources it
      lists.
- [ ] Destination: skip the `gp-*` masquerade and the egress masquerade for
      listed sources (except the internet); the host's other interfaces are
      NATed unless listed (the silent no-NAT case goes away).
- [ ] Route listed ranges announced by other nodes into their interfaces
      (`rp_filter`, LAN-reachable clients stay closed for new connections).
- [ ] Problems: a listed range announced by two nodes, a listed range nobody
      announces.
- [ ] Panel hint: the routes the LAN router needs.
- [ ] e2e on the lab: branch 10.221/24 ↔ dc 10.210/24 and a VPN client with
      real addresses; unlisted sources still NATed.

### U0 — UI frame

- [ ] `web/` with Vue 3, TypeScript, Vite, Tailwind 4; omni's tokens
      (`internal/ui/personal-ui/theme.css` in omni) and utilities (btn, card,
      chip, tab-bar, data-table, input).
- [ ] Shell: sidebar with sections and problem counters, page header with
      chips, tabs, search (Ctrl+K) placeholder.
- [ ] JSON API under `/api/`, SSE streams, cookie session, CSRF header;
      embedded with `go:embed`; Node build stage in the Dockerfile; Makefile
      targets; Go tests build without the UI.
- [ ] Behind an Ingress: `TRUSTED_PROXIES` (`X-Forwarded-For` for blocks,
      journal, sessions), plain HTTP portal option.

### U1, U2, N3, U3

As in the table above; break them into tasks when U0 is done.

### K — Kubernetes

- [ ] Manifests in `deploy/k8s`: Deployment without and with `hostNetwork`,
      LoadBalancer Service for the VPN ports (`externalTrafficPolicy:
      Local`, Cilium LB IPAM pool label), Ingress for the portal, `/data` on a
      host path (the test cluster has no StorageClass), privileged namespace.
- [ ] Images for the cluster: Docker Hub `crashntech/vpngw` (public), test
      tags `dev-<commit>`; never overwrite the `v*` tags.
- [ ] Check on the test cluster: VPN through the load balancer with client
      addresses kept, IKEv2 over NAT-T, the portal through the Ingress,
      routed sources with `hostNetwork` and a return route to the load
      balancer address, vpngw's marks and rules beside Cilium.
