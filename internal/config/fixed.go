package config

import (
	"net/netip"
	"time"
)

// Fixed values: what used to be settings and is the same everywhere.
const (
	// DataDir holds the gateway's state: the database, keys, certificates.
	DataDir = "/data"
	// ClientsDir holds the VPN client installers offered in the portal,
	// listed in its info.txt (built into the image with CLIENTS=true, or
	// mounted there).
	ClientsDir = "/usr/share/vpngw/clients"

	// Failed logins: AuthFailLimit failures within AuthFailWindow block the
	// address (or the user at it) for AuthBlockDuration.
	AuthFailLimit     = 10
	AuthFailWindow    = 5 * time.Minute
	AuthBlockDuration = 15 * time.Minute
	// AuditRetention is how long the journal keeps its entries.
	AuditRetention = 90 * 24 * time.Hour
	// AdminMaxAuthAge: admin changes need a sign-in this recent.
	AdminMaxAuthAge = 12 * time.Hour

	// FailbackHold: a node that was down takes its clients back only after
	// it has been up this long, so a flapping node does not move them back
	// and forth.
	FailbackHold = 5 * time.Minute

	// Sessions are checked with the IdP every RevalidateInterval, at most
	// RevalidateConcurrency at a time, and survive an IdP outage for
	// GracePeriod.
	RevalidateInterval    = 5 * time.Minute
	GracePeriod           = 15 * time.Minute
	RevalidateConcurrency = 10

	// OIDC claims: the user name, the groups, and the per-group VPN
	// attributes (vpnRoutes, vpnGateway, …; docs/authentik.md).
	UsernameClaim = "preferred_username"
	GroupsClaim   = "groups"
	RoutesClaim   = "vpn"

	// Routes given to clients at most; longer lists are merged into wider
	// routes (the firewall still allows only the exact networks).
	// AnyConnect's list must also fit into one RADIUS packet; strongSwan
	// clients reject IKE messages with many more traffic selectors;
	// OpenVPN clients take long to install thousands of routes.
	AnyConnectRouteLimit = 200
	OpenVPNRouteLimit    = 1000
	IKEv2RouteLimit      = 200

	// OpenVPNMTU is the tunnel MTU pushed to OpenVPN clients (TCP MSS is
	// clamped to it minus 60).
	OpenVPNMTU = 1420
)

// FullTunnelDNS are the DNS servers of full-tunnel logins whose group and
// VPN_DNS name none: their own resolvers are usually in their home
// network, which a full tunnel does not reach.
var FullTunnelDNS = []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("1.0.0.1")}
