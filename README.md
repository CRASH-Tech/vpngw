# vpngw — VPN gateway with OIDC sign-in

One Docker image that turns a host into a VPN gateway for **Cisco AnyConnect
(ocserv)**, **OpenVPN 2.6** and **IKEv2 (strongSwan, EAP-MSCHAPv2)**. Users sign
in to the portal with their company account (OIDC), get a VPN password and
ready-made profiles, and connect with any of the three protocols. Routes and
access come from the user's IdP groups and are enforced with nftables.

The operator never edits ocserv, OpenVPN or strongSwan configuration: the
application generates it, starts the servers and reloads them.

## Features

- Portal sign-in through OIDC (tested with Authentik); VPN password derived
  from the IdP session, shown on the portal, valid for `PASSWORD_LIFETIME`
  (30 days, the same for every user). It ends sooner, with the user's
  sessions, when the IdP blocks or removes the user (checked every 5 minutes).
  An admin can make their own password permanent (*Permanent* on the
  portal): the same password, no lifetime and no IdP checks; it ends only
  when another admin disconnects them in the panel (*Disconnect* revokes it).
- Logins `user@group` choose the network: routes (`vpnRoutes`), exclusions
  (`!cidr`, the most specific entry decides), DNS and an optional egress
  tunnel (`vpnGateway`) per group. The plain login `user` gets the networks
  of all groups except `0.0.0.0/0`: internet through the VPN only with an
  explicit group.
- Personal rules: on the portal each user narrows what goes through the
  VPN, login by login — networks and sites kept outside it (a home network,
  another VPN, a bank), or a login that sends only what it lists (a few
  sites, one network). Rules never give more than the groups, nor another
  exit; excluded networks are never routed into the tunnel and the firewall
  drops them, excluded sites of a full tunnel leave from the node the user is
  connected to. Applied at once to live sessions, without a disconnect; see
  [docs/tunnels.md](docs/tunnels.md#personal-rules).
- Built-in RADIUS server: PAP for ocserv, EAP-MSCHAPv2 (RFC 2759/3079/2548/3579)
  for strongSwan.
- Addresses from per-protocol pools; firewall table `inet vpngw` allows each
  client only its networks, regardless of the routes on the client — the
  gateway host's own services included (clients may only ping it and use its
  DNS); sites through the tunnels likewise reach only what they are allowed.
- Session revalidation against the IdP every 5 minutes, grace period of 15
  minutes when the IdP is down (fail closed afterwards), back-channel
  logout, immediate firewall updates when groups change.
- Mesh of sites: every node announces the networks it offers
  (`TUNNEL_EXPORTS`), traffic takes the cheapest path, through other nodes
  if needed; networks of other nodes are routed for every client allowed to
  reach them; `vpnGateway` sends a group's internet through a chosen exit
  node; several addresses per link with failover, probes (RTT, loss, path
  MTU) and the reason a link is down; a node joins with a one-time join
  string; the *Mesh* page draws the whole mesh live (links, load, RTT,
  loss, an hour of history, the users of every node) — see
  [docs/tunnels.md](docs/tunnels.md).
- Domain proxy: a group with `vpnDomains` (or routed hosts with
  `TUNNEL_TRANSIT_DOMAINS`) sends only those sites through its `vpnGateway`. The gateway's DNS answers them with addresses of a routed pool
  and forwards their connections; other traffic stays outside the tunnel.
- Emergency administrator that works for portal and all protocols without the IdP
  and reaches every network, the internet through this host.
- Admin panel: live sessions with traffic and rates (SSE) and a check of
  where a session's traffic goes, the sessions of every node of the mesh,
  users and traffic history with each login's networks and tunnels, the
  users' own rules (and *Reset rules*), journal
  with CSV export, search by user or address (Ctrl+K), status, settings,
  manual config overrides (an override saved against a generated config
  that has changed since is a problem, with the difference), certificate
  upload.
- Certificates: operator file (reloaded on change), upload in the panel,
  Let's Encrypt (HTTP-01) or a temporary self-signed certificate.

## Modes

- **VPN gateway** (`OIDC_ISSUER` set): user portal, AnyConnect, OpenVPN,
  IKEv2 and tunnels to remote sites.
- **Tunnel gateway** (`OIDC_ISSUER` empty): only the mesh node runs;
  ocserv, OpenVPN and strongSwan are not started. The admin panel is on
  `PORTAL_PORT` (8443) for the local administrator (`EMERGENCY_USER`/`EMERGENCY_PASS`);
  ports 443 and 80 stay free (80 is used only with `ACME_ENABLED=true`).
  Forwarded traffic from `transit` networks is routed into the tunnels;
  the host's own traffic is not; what other nodes offer comes from them.
  Minimal configuration:

```yaml
    environment:
      PORTAL_HOSTNAME: gw.example.com
      EMERGENCY_USER: admin
      EMERGENCY_PASS: change-me
      TUNNEL_EXPORTS: 192.168.10.0/24 transit  # offered to the mesh; its hosts use this node
      TUNNEL_JOIN: vpngw-join:...              # from `vpngw invite` on a node of the mesh
```

## Quick start

1. Configure the IdP — for Authentik follow [docs/authentik.md](docs/authentik.md)
   (scope mapping `vpn`, `offline_access`, refresh token validity, back-channel logout).
2. Point DNS for `VPN_HOSTNAME` (and `PORTAL_HOSTNAME`) to the host and open
   TCP 80/443, UDP 443/500/4500/1194 (OpenVPN: `OPENVPN_PROTO`/`OPENVPN_PORT`).
3. Create `docker-compose.yml`:

```yaml
services:
  vpngw:
    image: vpngw:latest
    network_mode: host
    cap_add: [NET_ADMIN]
    devices: [/dev/net/tun]
    volumes: [./data:/data]
    restart: unless-stopped
    environment:
      VPN_HOSTNAME: vpn.example.com
      PORTAL_HOSTNAME: portal.example.com      # same as VPN_HOSTNAME → portal on :8443
      OIDC_ISSUER: https://auth.example.com/application/o/vpn/
      OIDC_CLIENT_ID: vpngw
      OIDC_CLIENT_SECRET: change-me
      ADMIN_GROUP: vpn-admins
      EMERGENCY_USER: superadmin
      EMERGENCY_PASS: change-me-too
      ACME_ENABLED: "true"                       # optional: Let's Encrypt (off by default)
      ACME_EMAIL: admin@example.com
```

4. `docker compose up -d`, open the portal and sign in.

To use your own certificate, put `tls.crt` (full chain) and `tls.key` into
`./data/tls/` — replacing the files later reloads all services without
dropping sessions.

The host must have IPv4 forwarding enabled (`net.ipv4.ip_forward=1`; Docker
usually enables it). If Docker is installed, vpngw adds ACCEPT rules for the
VPN pools to the `DOCKER-USER` chain because Docker's `FORWARD` policy is DROP.

## Configuration

Every setting can be given as an environment variable or in the admin
panel (*Settings*). A setting given in the environment is fixed: the panel
shows it greyed out and it can only be changed in the environment
(docker-compose). The other settings are changed in the panel; *reset*
returns them to the default.

Nothing about keys, certificates of the internal CA or daemon configs has
to be set: vpngw generates, derives and renews them (the node key, the
overlay address, the mesh listener on `0.0.0.0:444`, the path MTU of each
link, the OpenVPN CA and keys, the daemon configs). *Settings* marks such
values *automatic* and shows the value in use; a value set by hand wins.
For declarative deployments every secret setting can also be read from a
file: `<KEY>_FILE=/run/secrets/…` (a Kubernetes or Docker secret), e.g.
`EMERGENCY_PASS_FILE`, `OIDC_CLIENT_SECRET_FILE`, `MASTER_KEY_FILE`,
`TUNNEL_PRIVATE_KEY_FILE`; the variable itself wins, and a file that cannot
be read stops the gateway.
*Settings → Advanced → Export* writes the node's settings as a `.env`:
every value not at its default, the generated node key and the neighbours
made in the panel or with join strings as `TUNNEL_PEER_*` — secrets only
when asked (after a recent sign-in), and the export goes to the journal.

The environment is checked at startup, tunnel peers (`TUNNEL_PEER_*`)
included, with the same rules as the panel. Invalid values, unknown
variables that look like settings (typos) and invalid peers stop the
gateway with a list of all problems, e.g.:

```
vpngw: invalid configuration, not starting:
  - unknown setting OPENVPN_PROTOCOL (did you mean OPENVPN_PROTO?)
  - TUNNEL_PEER_DC1: networks behind the site: 0.0.0.0/0 would send everything into this tunnel; mark the site as internet exit instead
```

Defaults:

| Variable | Default | Meaning |
|---|---|---|
| `NODE_NAME` | `VPN_HOSTNAME` | name of this gateway in the panel header, page titles and for other sites |
| `GEOIP_DB` | DB-IP's free database, downloaded monthly into `/data/geoip` | countries of addresses on the map: an mmdb file or https URL of one's own, or `off` |
| `VPN_ENDPOINTS` | | more addresses clients may use, e.g. `Riga=vpn-riga.example.com, vpn2.example.com`; the portal lists them all, `.ovpn` profiles fail over between them; the certificate must cover them for AnyConnect/IKEv2 |
| `VPN_POOLS` | `10.250.0.0/18` | client address ranges: one for all protocols, or per protocol with several each (`anyconnect=10.250.0.0/24 10.250.3.0/24, openvpn=10.250.1.0/24`); a group's `vpnPool` takes precedence, see [docs/addressing.md](docs/addressing.md) |
| `VPN_DNS`, `VPN_DNS_DOMAIN` | | defaults when a full-tunnel group has no DNS (without them: 1.1.1.1 and 1.0.0.1, as clients' own resolvers are usually in their home network, which a full tunnel does not reach). Split-tunnel logins get no DNS at all: clients keep their own resolvers |
| `SESSION_LIMIT` | `3` | sessions per user |
| `PASSWORD_LIFETIME` | `30d` | how long a VPN password lives (`30d`, `12h`); the IdP's refresh tokens must live at least as long |
| `CLIENT_TO_CLIENT` | `false` | traffic between VPN clients |
| `OPENVPN_PORT` / `PORTAL_PORT` | `1194` / `8443` | ports |
| `OPENVPN_PROTO` | `udp` | OpenVPN transport (`udp`, `tcp`); clients get MTU 1420. The TCP MSS of all clients' connections is clamped to 1240 (1280-byte packets in the tunnel) |
| `ENABLE_ANYCONNECT` / `ENABLE_OPENVPN` / `ENABLE_IKEV2` | `true` | protocols |
| `ACME_ENABLED` / `ACME_EMAIL` | `false` | Let's Encrypt (HTTP-01 on port 80) when no certificate file is present |
| `TLS_CERT_FILE` / `TLS_KEY_FILE` | `/data/tls/tls.{crt,key}` | operator certificate |
| `MASTER_KEY` | generated in `/data/master.key` | encryption of secrets |
| `METRICS_TOKEN` | generated | token for `/metrics`, in the URL (see [Metrics](#metrics)) |
| `PORTAL_HTTP_LISTEN` | | plain HTTP portal (e.g. `:8080`) for a proxy that terminates TLS, such as a Kubernetes Ingress; the portal's address is then `https://PORTAL_HOSTNAME` |
| `TRUSTED_PROXIES` | | proxies in front of the portal (the Ingress controller's addresses): from them the client address is taken from `X-Forwarded-For` (the rightmost address that is no trusted proxy), for blocks, the journal and sessions |
| `TUNNEL_EXPORTS` | | networks behind this host, offered to the mesh (`0.0.0.0/0` = internet exit); after a network `backup` (this node carries it only while no node offers it without the mark, for its own clients too), `transit` (its hosts use this node as gateway into the mesh), `transit via a,b` (and leave for the internet through those nodes), see [docs/tunnels.md](docs/tunnels.md) |
| `TUNNEL_*`, `TUNNEL_PEER_<NAME>_*` | | the mesh node and its links, see [docs/tunnels.md](docs/tunnels.md) |
| `ROUTED_SOURCES` | | sources (VPN pools, routed hosts of any node) that reach this node's networks with their own addresses; the LAN routes them back here, see [docs/tunnels.md](docs/tunnels.md#routed-sources-no-nat) |
| `VPN_DOMAIN_POOL` | `198.18.0.0/15` | addresses for names that go through the VPN by name (`vpnDomains`, users' rules; see [docs/authentik.md](docs/authentik.md) and [personal rules](docs/tunnels.md#personal-rules)); the first one is the gateway's DNS server for such logins; a name holds its address for an hour after its last use |
| `TUNNEL_TRANSIT_DOMAINS` / `_GATEWAY` / `_DNS` | | domain proxy for the transit hosts, see [docs/tunnels.md](docs/tunnels.md) |
| `LOG_LEVEL` | `info` | |

The full list with descriptions is in the admin panel and in
[internal/config/config.go](internal/config/config.go). Fixed, not
settings: the state lives in `/data`; sessions are checked with the IdP
every 5 minutes and survive an IdP outage for 15; 10 failed logins within
5 minutes block the address (or the user at it) for 15 minutes; the
journal keeps 90 days; the OIDC claims are `preferred_username`, `groups`
and `vpn` (see [docs/authentik.md](docs/authentik.md)); all of them are in
[internal/config/fixed.go](internal/config/fixed.go). In the mesh every
node links with every other by itself, a link's PSK is derived from the
two node keys, and a link without an answer for 5 s is dialled again.

**Wildcard certificates and IKEv2.** strongSwan-based clients do not match
wildcard certificate names. The gateway's IKE identity is
`VPN_HOSTNAME` when the certificate names it exactly, otherwise another
(non-wildcard) name from the certificate; the generated client profiles use
the same identity.

**AnyConnect profile.** ocserv hands Cisco Secure Client an XML profile
named after `VPN_HOSTNAME` (e.g. `vpn.example.com.xml`) listing the VPN
endpoints; the client stores profiles by file name, so gateways do not
replace each other's entries.

**Large lists.** Clients get at most 1000 routes with OpenVPN, 200 with
AnyConnect (and what fits into one RADIUS packet) and 200 traffic
selectors with IKEv2; longer lists are merged
into wider routes (the admin panel's user page says so), while the firewall
still allows only the exact networks. Tested with 20000 networks and 50000
`vpnDomains`: every protocol connects in a few seconds. Without the limits
OpenVPN clients spend long installing routes and IKEv2 clients reject the
IKE message (strongSwan above about 600 traffic selectors). The IdP sends
the lists in the token, so very long ones make tokens large.

**MikroTik.** A login's *MikroTik .rsc* on the portal is a script for
RouterOS 7.17 and later: upload it and run `/import file-name=<name>.rsc`. It
adds the OpenVPN interface with the login, password and key, and a masquerade
rule for the networks behind the router; a newer script replaces it, and a
new VPN password needs one. RouterOS reads only a short list of routes:
longer ones are merged into about 20. Networks excluded from the VPN need
their own route on the router (its own networks are kept), and RouterOS
checks the server certificate's CA but not its name. For a router that stays
connected use a permanent password.

**Client downloads.** The installers and app store links listed in
`/usr/share/vpngw/clients/info.txt` are shown in the portal's instructions, in the tab of
their protocol and operating system:

```yaml
anyconnect:                       # protocol: anyconnect, openvpn or ikev2
  - description: Cisco Secure Client
    os: windows                   # windows, macos, linux, ios or android
    file: anyconnect/client.msi   # relative to info.txt
  - description: Cisco Secure Client
    os: ios
    link: https://apps.apple.com/app/...
```

Images built with `CLIENTS=true` contain the repository's `clients/`
directory (the installers themselves are not in git: put them next to
`info.txt` before building); without it the list is empty and the portal
shows no clients. Mount another directory there to change the list without
rebuilding.
Only files listed in `info.txt` are served, and only to signed-in users;
clients of disabled protocols are hidden. Problems in `info.txt` (missing
files, bad paths) are logged and the rest of the list is shown.

**OpenVPN certificate.** OpenVPN uses the portal's certificate too. Its
clients do not read the system trust store, so `.ovpn` profiles carry the
root of the chain (taken from the system CA bundle, e.g. ISRG Root X1) and pin
the certificate's subject CN (`verify-x509-name`). If the certificate is
self-signed, expired, has no CN or its root is unknown, OpenVPN falls back to an
internal CA (made on first start, valid 20 years); its server certificate
is issued and renewed by vpngw itself, 30 days before it expires (OpenVPN
restarts and clients reconnect with their token). The same happens within 10
minutes after the portal's certificate has expired. Profiles
downloaded before such a switch must be downloaded again. DH parameters (2048-bit) are generated on first start in the
background; ECDHE is used until they are ready.

## How it works

```
                 ┌──────────────────────── container (host network) ───────────────────────┐
 TCP 443 ──► SNI router ──► portal (Go)            ┌─► ocserv  ─┐
             └─(PROXY v2)──► ocserv :4443           │            │  RADIUS 127.0.0.1:1812/1813
 UDP 443 ─────────────────► ocserv DTLS             │            ▼
 UDP 1194 ────────────────► OpenVPN ── management ──┼──────► vpngw core ◄── OIDC (refresh, logout)
 UDP 500/4500 ────────────► charon ─── VICI ────────┘            │
                                                   nftables table inet vpngw + policy routing
```

- `cmd/vpngw` — entry point, process supervision, listeners.
- `internal/core` — users, passwords, authorization, sessions, revalidation.
- `internal/oidc`, `internal/radius`, `internal/eap`, `internal/policy`,
  `internal/ipam`, `internal/firewall`, `internal/backend/{ocserv,openvpn,strongswan}`,
  `internal/portal`, `internal/admin`, `internal/store`, `internal/tlsmgr`, `internal/supervisor`.
- `internal/tunnels` + `internal/mesh` — links to remote sites: the node (Noise sessions over UDP, TCP or TLS, probes, failover between a site's addresses) and its configuration.
- `templates/` — backend config templates (ocserv, OpenVPN, strongSwan, RADIUS).
- `web/` — the web UI (Vue 3, TypeScript, Vite, Tailwind 4, omni's theme),
  embedded from `internal/ui`: the user portal at `/`, the sign-in page at
  `/login`, the admin panel at `/admin/`. It talks to the JSON API under
  `/api/` (`internal/portal/api.go` for the sign-in and the portal,
  `internal/admin/api*.go` for the panel). Downloads (`/download/{kind}`,
  `/clients/…`, `/dl/{token}`) and the OIDC endpoints (`/oidc/login`,
  `/oidc/callback`, `/oidc/backchannel-logout`) are plain Go handlers.

## Development

```sh
make test     # unit tests (EAP vectors, policy, RADIUS, revalidation with a mock IdP, golden configs)
make web      # the web UI into internal/ui/dist (npm, or a node container without it)
make web-test # its unit tests (vitest)
make build    # the binary with the UI (make build-go: without, if never built)
make image    # build the image
make run-dev  # run deploy/dev (needs deploy/dev/.env)
make e2e      # end-to-end scenarios against deploy/dev and the test IdP
```

Go builds and tests need no Node: without the `embedui` build tag the binary
carries no UI and `/` says so. For work on the UI, `cd web &&
VPNGW_BACKEND=https://<portal>:8443 npm run dev` serves it with hot reload
and passes the API and the sign-in pages to that gateway: sign in at
`http://localhost:5173/login/local` (the local administrator), then the
panel is at `http://localhost:5173/admin/` and the portal at
`http://localhost:5173/`.

The image is built with or without VPN client installers (build argument
`CLIENTS`). `make image` includes them when installers lie next to
`clients/info.txt` (they are not in git); a plain `docker build .` and the
CI image (`ghcr.io/<owner>/<repo>`, pushed from `master` and `v*` tags) are
built with `CLIENTS=false`, and the portal then shows no client downloads:

```sh
docker build --build-arg CLIENTS=true -t vpngw .   # with clients/
docker build -t vpngw .                             # without (default)
```

An image without them can still offer clients: mount a directory with an
`info.txt` at `/usr/share/vpngw/clients`.

See [docs/progress.md](docs/progress.md) and [docs/manual-testing.md](docs/manual-testing.md).

## Metrics

`/metrics` (portal port, Prometheus text format) is read with the token in the
URL: `/metrics?token=…`. Any other request — no token, a wrong one, the token
in a header, from localhost too — gets 404, as if there were no metrics, and
counts towards the block of its address like a failed sign-in. The token is
generated and kept encrypted in the database; *Settings → Advanced → Metrics*
shows the URL (after a recent sign-in), the export with secrets has it.
`METRICS_TOKEN` (or `METRICS_TOKEN_FILE`) sets it instead. A scrape job:

```yaml
- job_name: vpngw
  scheme: https
  metrics_path: /metrics
  params: {token: ["<the token>"]}
  static_configs: [{targets: ["vpn.example.com:8443"]}]
```

A proxy in front of the portal (an Ingress controller) may log request URLs,
the token included: scrape the portal port directly, or keep such logs
private. Besides gateway health (backends, IdP, certificate, pools, sessions
per protocol) it has:

| Metric | Labels | Meaning |
|---|---|---|
| `vpngw_user_connections_total` | `user`, `protocol` | sessions established |
| `vpngw_user_traffic_bytes_total` | `user`, `protocol`, `direction` | traffic; `received` from the client, `sent` to it |
| `vpngw_user_sessions` | `user`, `protocol` | live sessions |
| `vpngw_user_last_connect_timestamp_seconds` | `user`, `protocol` | last session established |
| `vpngw_mesh_link_up`, `_degraded` | `site` | a tunnel to the site is up; it loses probes or answers late |
| `vpngw_mesh_link_rtt_seconds`, `_loss_ratio`, `_path_mtu` | `site` | smoothed round-trip time, probes lost over 30 s, measured path MTU |
| `vpngw_mesh_link_bytes_total`, `_reconnects_total` | `site` (`direction`) | traffic with the site; established tunnels lost |
| `vpngw_mesh_refused_total` | `reason` | refused tunnel connections: `unknown_key`, `wrong_node_key`, `hello`, `version` |
| `vpngw_mesh_node_reachable`, `_hops`, `_bytes_total` | `node` (`direction`) | a node of the mesh can be reached, links on the path, traffic with it |
| `vpngw_mesh_transit_bytes_total` | | traffic of other nodes passed on through this one |

The `_total` counters count since the gateway started; use `increase()` or
`rate()` in queries, e.g. traffic per user over 30 days:
`sum by (user) (increase(vpngw_user_traffic_bytes_total[30d]))`.

