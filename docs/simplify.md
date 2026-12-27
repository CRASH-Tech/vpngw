# Simplification — plan

Fewer settings, same features. Agreed on 2026-12-22. Nobody runs vpngw in
production yet: settings are removed without migration, and a removed
variable left in the environment stops the gateway as an unknown setting.

## Kept

All three protocols and RADIUS; OIDC with revalidation and back-channel
logout; `user@group`; group attributes `vpnRoutes`, `vpnPool`, `vpnDNS`,
`vpnGateway`, `vpnDomains`; the domain proxy (`TUNNEL_TRANSIT_DOMAINS*`
too, reworked later); mesh transports udp, aead and tls with Elligator;
join, invites, `TUNNEL_PEER_*`; `ROUTED_SOURCES`; GeoIP on the map;
`/metrics`; the panel's pages (only the fields of removed settings go).

## Settings: 88 → 43

Constants (16): `AUTH_FAIL_LIMIT`, `AUTH_FAIL_WINDOW`,
`AUTH_BLOCK_DURATION`, `AUDIT_RETENTION_DAYS`, `ANYCONNECT_ROUTE_LIMIT`,
`OPENVPN_ROUTE_LIMIT`, `IKEV2_ROUTE_LIMIT`, `OIDC_REVALIDATE_INTERVAL`,
`OIDC_GRACE_PERIOD`, `OIDC_MAX_CONCURRENCY`, `DOCKER_COMPAT`,
`IKEV2_KERNEL_LIBIPSEC`, `IKEV2_LOCAL_ID` (auto), `OPENVPN_MTU`,
`VPN_FULL_TUNNEL_DNS`, `ADMIN_MAX_AUTH_AGE`.

Removed (29): `OIDC_INTROSPECTION`, `OIDC_ID_TOKEN_DECRYPTION_KEY`,
`OIDC_SCOPES_EXTRA`, `OIDC_USERNAME_CLAIM`, `OIDC_GROUPS_CLAIM`,
`OIDC_ROUTES_CLAIM`, `OIDC_LOGOUT` (sign-out stays in the app),
`ACME_STAGING`, `METRICS_ALLOWED_NETWORKS`, `DATA_DIR` (always `/data`),
`CLIENTS_DIR` (always `/usr/share/vpngw/clients`), `DEV_MODE`,
`NODE_COUNTRY`, `TUNNEL_BANDWIDTH`, `EMERGENCY_ROUTES`,
`EMERGENCY_GATEWAY`, `EMERGENCY_DOMAINS` (the emergency administrator
reaches everything), `TUNNEL_LOCAL_NETWORKS`, `TUNNEL_TRANSIT_SOURCES`,
`TUNNEL_TRANSIT_GATEWAY`, `TUNNEL_EXPORT_ACL`, `TUNNEL_POLICY`,
`TUNNEL_FAILBACK_HOLD`, `TUNNEL_PSK`, `TUNNEL_TLS_INSECURE`,
`TUNNEL_MTU`, `TUNNEL_DEAD_AFTER`, `TUNNEL_LOG_CONNECTIONS`,
`TUNNEL_AUTO_LINKS` (always on). Also the group attribute `vpnPolicy`.

## Stages

Every stage: unit tests, docs and chart updated, lab rollout and check,
commit and push to master.

### S1 — Constants and plain removals (done)

- The 16 constants above become Go constants where they are used.
- Remove `OIDC_INTROSPECTION`, `OIDC_ID_TOKEN_DECRYPTION_KEY`,
  `OIDC_SCOPES_EXTRA`, the three claim names (fixed:
  `preferred_username`, `groups`, `vpn`), `OIDC_LOGOUT` (the `app`
  behaviour stays), `ACME_STAGING`, `DATA_DIR`, `CLIENTS_DIR`,
  `DEV_MODE`, `NODE_COUNTRY` (country from GeoIP only),
  `TUNNEL_BANDWIDTH` (the map shows traffic, no load).
- Emergency administrator: every network, the internet through this
  host; remove `EMERGENCY_ROUTES`, `EMERGENCY_GATEWAY`,
  `EMERGENCY_DOMAINS`.
- Saved panel values of removed settings are deleted from the database.
- Repository: drop the leftover `go-proxy/` and the `vpngw` binary in the
  root, `doc/plan.md`, `doc/fixes.md`, `docs/rework.md`, the *Stages* and
  *Open questions* of `docs/mesh.md`.

### S2 — goproxy leftovers (done)

- Remove flowlog (`TUNNEL_LOG_CONNECTIONS`), `TUNNEL_TLS_INSECURE` (a tls
  peer's certificate is never checked: the Noise keys authenticate it),
  `TUNNEL_DEAD_AFTER` (constant 5 s), `GOPROXY_*` in comments.
- PSK: every link's PSK is derived from the two node keys (as automatic
  links do today); `TUNNEL_PSK` and the neighbour's PSK go, join stops
  sending one. Links made with invites reconnect once after the update.
- `TUNNEL_AUTO_LINKS` goes: automatic links always on.
- The database drops the PSK of links and the columns left from before
  the mesh (`subnets`, `exit`, `nat`, `address`, `allow`).

### S3 — Metrics (done)

- `/metrics?token=…` only; a wrong or missing token is 404; no exception
  for localhost; failures count towards the brute-force block.
- The token is generated, stored encrypted and shown in *Settings*
  (automatic, after a recent sign-in); `METRICS_TOKEN` /
  `METRICS_TOKEN_FILE` override it.
- Remove `METRICS_ALLOWED_NETWORKS` and the `vpngw_session_*` metrics.
- Chart README: a ServiceMonitor example passes the token as a parameter; README notes
  that proxies in front may log URLs.

### S4 — One list: `TUNNEL_EXPORTS` with marks (done)

```
TUNNEL_EXPORTS=10.4.0.0/16 backup, 10.221.0.0/24 transit via vpn-test3,vpn-test4, 0.0.0.0/0
```

- A plain network is behind this host: offered to the mesh, always routed
  through the host. Who of the VPN users reaches it is the IdP's call.
- `transit`: its hosts also go through this node into the mesh (all the
  mesh offers); their internet through this host, or with `via a,b`
  through those nodes (as `vpnGateway`).
- `backup`: this node carries the network only while no node offering it
  without the mark is reachable (since 0.3.7 for its own clients too).
- `0.0.0.0/0`: internet exit.
- Remove `TUNNEL_LOCAL_NETWORKS`, `TUNNEL_TRANSIT_SOURCES`,
  `TUNNEL_TRANSIT_GATEWAY`, `TUNNEL_EXPORT_ACL`. The domain proxy's
  `TUNNEL_TRANSIT_DOMAINS*` apply to the `transit` networks; its gateway
  defaults to their `via`. All transit networks of a node take the same
  `via` (the node routes its transit hosts alike).

### S5 — Exits without policies (done)

- A network offered by several nodes: this host; then the more specific
  network; then the nodes without `backup`, nearest by round-trip time;
  then those with `backup`, nearest first.
- `vpnGateway: a,b`: the reachable one of them with the lowest RTT; none
  reachable: the nearest reachable internet exit; no exit at all: dropped.
- The choice is made when the client connects and kept while its node is
  up; a preferred node that comes back takes the client after 5 minutes.
- Remove `TUNNEL_POLICY`, `TUNNEL_FAILBACK_HOLD`, `vpnPolicy`, the modes
  pin, failover, balance and deny, hashing clients over nodes; the rules
  editor of *Mesh → Networks*. `test/e2e/sites.sh` checks the new
  behaviour.

### S6 — Automatic MTU (done)

- Remove `TUNNEL_MTU`: the MTU of each link's interface follows its
  measured path MTU (udp); a node accepts packets up to the largest size
  whatever its own MTU. Stream transports (aead, tls) use a fixed MTU.
  Done: every node offers 1320 (`mesh.DefaultMTU`, 1372 bytes on the wire
  over udp); the path MTU search lowers it per link, as before.
- Checked on the lab: the Kubernetes node (which needed 1260 by hand),
  large packets with DF set, a download through the tunnel. Should the
  measurement not hold, a constant 1260 instead.
