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
