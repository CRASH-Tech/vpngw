# Progress

Status of the stages from the original specification (doc/plan.md, in the
git history).

| # | Stage | State | Notes |
|---|---|---|---|
| 1 | Skeleton | done | Go project, env/DB settings, SQLite with migrations, master key, supervisor, Dockerfile, `/healthz`, CI |
| 2 | OIDC and portal | done | Login with PKCE+nonce, HS256/RS256 and JWE ID tokens, refresh token encrypted, password issue/reissue, claims → route profiles |
| 3 | OpenVPN + nftables + IPAM | done | management-client-auth, `.ovpn` with per-user tls-crypt-v2 key and revocation, firewall, NAT, policy routing for `vpnGateway` |
| 4 | AnyConnect | done | RADIUS PAP + accounting, ocserv, SNI router with PROXY v2, ACME (HTTP-01; not exercised here — ports are not public) |
| 5 | IKEv2 | done | EAP-MSCHAPv2 over RADIUS, VICI, connection per profile (`remote.groups`), Windows/Apple/Android/Linux profiles |
| 6 | Revalidation and revocation | done | refresh loop with jitter and concurrency limit, grace period, back-channel logout, group changes |
| 7 | Admin panel | done | live sessions (SSE), users, traffic history, journal + CSV, routes, status, settings, configs |
| 8 | Polishing | done | brute-force protection, security headers, metrics, README, Authentik guide, manual checklist |

| — | Personal rules ([user-rules.md](user-rules.md)) | done | users narrow their logins on the portal: networks and sites outside the VPN for every login, whitelists per login, the most specific entry (`vpnRoutes` too); every protocol (OpenVPN `net_gateway`, the complement for AnyConnect and IKEv2), the DNS server's name decisions, excluded names of a full tunnel around the exit (`bypass`); portal, panel and map pages; e2e |
| — | Tunnels to remote sites | done | mesh node (`internal/mesh`); peers in the panel or env; peer subnets for all clients; `vpnGateway` = peer for internet; tested with a local site and a real remote site |
| — | Mesh, stage 5 ([mesh.md](mesh.md)) | done | *Mesh* page: live map (nodes, links, sessions, traffic, RTT, loss), node and link panels, path highlighting, one hour of link history, networks offered by the nodes, users of every node, their paths and traffic per exit, trace (a client and a destination → access, network, rule, exit, backups, path, and what the exit does with it); mesh RPC (routed control messages) to ask other nodes |
| — | Mesh, stage 4 ([mesh.md](mesh.md)) | done | join strings: one-time invitations (*Tunnels → Join*, `vpngw invite`), joining in the Noise handshake (name, key, overlay address checked; the PSK derived from the two keys), `TUNNEL_JOIN`, `vpngw join`; invitations listed and revocable, joins in the journal |
| — | Mesh, stage 3 ([mesh.md](mesh.md)) | done | exits: the nearest node offering a network, `backup` after the others, a group's `vpnGateway` list (the nearest that is up, else the nearest internet exit); sticky while up, failback after 5 minutes; route sets per class of clients; *Mesh → Networks*, user page, metrics (rules, `vpnPolicy` and hashing clients over nodes removed: [simplify.md](simplify.md) S5) |
| — | Mesh, stage 2 ([mesh.md](mesh.md)) | done | node records flooded over the links, cheapest paths, transit by destination node, an interface per node, exports and ACL instead of per-site SUBNETS/EXIT/ALLOW, overlay addresses; protocol 3 |
| — | Mesh, stages 0–1 ([mesh.md](mesh.md)) | done | goproxy code owned as `internal/mesh`; probes (RTT, loss, dead links), several addresses per site with failback, down reasons and refused connections, MTU negotiation and path MTU search, link metrics |

## Verification

- `go test ./...` — EAP-MSCHAPv2/MPPE on RFC 2759/3079 vectors, CIDR logic,
  crypto, IPAM, firewall scripts, RADIUS PAP/EAP over UDP with
  Message-Authenticator and MPPE keys, revalidation with a mock IdP
  (rotation, `invalid_grant`, grace period, widened/narrowed groups,
  back-channel logout), golden backend configs.
- `make e2e` against the dev deployment and the Authentik test IdP, with real
  `openconnect`, `openvpn` 2.6 and strongSwan `swanctl` clients:
  connection and pool address, allowed/excluded/foreign networks (with a
  manual route on the client), traffic counters and admin disconnect, wrong
  password, session limit, password reissue, brute-force block, no secrets in
  logs, tunnels: peer subnets per profile, internet via the host or via a
  site (`vpnGateway`); users' own rules (a whitelist login, a home network
  and a VPN network excluded from a full tunnel, an excluded site reached
  around the exit). A local tunnels-only vpngw (`test/e2e/fakedc.sh`) plays a
  remote site with 10.4.0.0/16 and an internet exit; optionally a real site
  (`E2E_REMOTE_TARGET`).
- `make e2e-sites`: three tunnels-only nodes in containers — links with
  several addresses, transit through a third node, path MTU, refused
  unknown nodes, domain proxy for routed hosts, and exits: two nodes
  offering the same networks (the nearest for all routed hosts, a backup,
  failover when a node stops and the failback hold); joining: a bare node joins with `TUNNEL_JOIN`
  and is seen across the mesh, a used string is refused with its reason,
  `vpngw join` with a string of another node, a restart keeps the link.

## Deviations from the specification

- The e2e stand uses the provided Authentik instead of a Keycloak container;
  IdP-side changes (blocking a user, changing groups) are covered by unit
  tests with a mock IdP and by the manual checklist.
- nftables is driven through `nft -f` transactions instead of the
  `google/nftables` library: each change is still one atomic transaction and
  the table is never recreated after start.
- ocserv cannot combine RADIUS with `config-per-group`, so `tunnel-all-dns`
  per profile is not used; full-tunnel profiles route DNS through the tunnel
  anyway.
- No admin "group → routes" fallback mappings: access comes only from the
  IdP routes claim, routing from tunnel peers. The emergency admin reaches
  every network, the internet through this host.
- When the IdP is unreachable beyond the grace period, sessions are
  terminated and new connections refused, but the password is kept: it works
  again after the next successful check. `invalid_grant` revokes the password.
- Authentik does not revoke offline refresh tokens on logout; immediate
  revocation needs back-channel logout (the IdP must reach the portal).
