package config

import "strings"

// Sections group the settings by meaning for the panel's Settings page, in
// the order it shows them.
var Sections = []struct{ ID, Title, About string }{
	{"identity", "This gateway", "Names and addresses of this gateway, where it keeps its state, logging."},
	{"protocols", "Protocols", "The VPN protocols users connect with."},
	{"addresses", "Addresses", "Client address pools, DNS, routes pushed to clients, session limits."},
	{"mesh", "Mesh", "This node in the mesh: its key, listen addresses, exports, routed sources and exits."},
	{"idp", "Identity provider", "OpenID Connect sign-in, the claims read from it, revalidation, admin access."},
	{"security", "Security", "Encryption key, blocks after failed logins, the journal, metrics, proxies."},
	{"certificates", "Certificates", "The TLS certificate of the portal and the VPN, or Let's Encrypt."},
	{"admin", "Local administrator", "The administrator that signs in without the identity provider."},
}

var sectionOfGroup = map[string]string{
	"General": "identity", "OIDC": "idp", "Network": "addresses", "Protocols": "protocols",
	"Tunnels": "mesh", "Certificates": "certificates", "Admin": "admin", "Security": "security",
}

// Section is the Sections id the setting belongs to.
func (d *Def) Section() string {
	if s, ok := sectionOfGroup[d.Group]; ok {
		return s
	}
	return "identity"
}

var titles = map[string]string{
	"VPN_HOSTNAME": "VPN hostname", "VPN_ENDPOINTS": "Extra VPN addresses", "PORTAL_HOSTNAME": "Portal hostname",
	"NODE_NAME": "Node name", "NODE_COUNTRY": "Country", "GEOIP_DB": "Country database", "PORTAL_PORT": "Portal port", "PORTAL_HTTP_LISTEN": "Plain HTTP listener",
	"DATA_DIR": "Data directory", "CLIENTS_DIR": "Client installers directory", "LOG_LEVEL": "Log level",
	"DEV_MODE": "Development mode",

	"OIDC_ISSUER": "Issuer URL", "OIDC_CLIENT_ID": "Client ID", "OIDC_CLIENT_SECRET": "Client secret",
	"OIDC_ID_TOKEN_DECRYPTION_KEY": "ID token decryption key", "OIDC_SCOPES_EXTRA": "Extra scopes",
	"OIDC_USERNAME_CLAIM": "Username claim", "OIDC_GROUPS_CLAIM": "Groups claim", "OIDC_ROUTES_CLAIM": "Routes claim",
	"OIDC_REVALIDATE_INTERVAL": "Revalidation interval", "OIDC_GRACE_PERIOD": "Grace period during an outage",
	"OIDC_MAX_CONCURRENCY": "Parallel requests", "OIDC_INTROSPECTION": "Token introspection", "OIDC_LOGOUT": "Sign-out",
	"ADMIN_GROUP": "Admin group", "ADMIN_MAX_AUTH_AGE": "Admin sign-in age",

	"EMERGENCY_USER": "Username", "EMERGENCY_PASS": "Password", "EMERGENCY_ROUTES": "Networks",
	"EMERGENCY_GATEWAY": "Internet exit", "EMERGENCY_DOMAINS": "Domains through the exit",

	"VPN_POOLS": "Client address pools", "VPN_DOMAIN_POOL": "Domain address pool", "VPN_DNS": "DNS servers",
	"VPN_DNS_DOMAIN": "DNS search domain", "VPN_FULL_TUNNEL_DNS": "DNS for full tunnel", "CLIENT_TO_CLIENT": "Client to client",
	"DOCKER_COMPAT": "Docker compatibility", "SESSION_LIMIT": "Sessions per user",
	"ANYCONNECT_ROUTE_LIMIT": "AnyConnect route limit", "OPENVPN_ROUTE_LIMIT": "OpenVPN route limit",
	"IKEV2_ROUTE_LIMIT": "IKEv2 traffic selector limit",

	"ENABLE_ANYCONNECT": "AnyConnect", "ENABLE_OPENVPN": "OpenVPN", "ENABLE_IKEV2": "IKEv2",
	"OPENVPN_PORT": "OpenVPN port", "OPENVPN_PROTO": "OpenVPN transport", "OPENVPN_MTU": "OpenVPN MTU",
	"IKEV2_LOCAL_ID": "IKEv2 server identity", "IKEV2_KERNEL_LIBIPSEC": "IKEv2 userspace IPsec",

	"TUNNEL_PRIVATE_KEY": "Node key", "TUNNEL_ADDRESS": "Overlay address", "TUNNEL_EXPORTS": "Exported networks",
	"TUNNEL_EXPORT_ACL": "Who may use the exports", "ROUTED_SOURCES": "Routed sources", "TUNNEL_LISTEN": "Listen addresses",
	"TUNNEL_PUBLIC_ENDPOINTS": "Public addresses", "TUNNEL_TRANSPORT": "Default transport", "TUNNEL_AUTO_LINKS": "Link with every node", "TUNNEL_BANDWIDTH": "Uplink capacity", "TUNNEL_JOIN": "Join string",
	"TUNNEL_PSK": "Default pre-shared key", "TUNNEL_MTU": "Link MTU", "TUNNEL_DEAD_AFTER": "Link timeout",
	"TUNNEL_TLS_INSECURE": "Accept self-signed peers", "TUNNEL_TRANSIT_SOURCES": "Routed hosts",
	"TUNNEL_LOCAL_NETWORKS": "Local networks", "TUNNEL_TRANSIT_GATEWAY": "Internet exit of routed hosts",
	"TUNNEL_TRANSIT_DOMAINS": "Domains of routed hosts", "TUNNEL_TRANSIT_DOMAINS_GATEWAY": "Exit for those domains",
	"TUNNEL_TRANSIT_DOMAINS_DNS": "DNS for those domains", "TUNNEL_POLICY": "Exit rules",
	"TUNNEL_FAILBACK_HOLD": "Failback hold", "TUNNEL_LOG_CONNECTIONS": "Log connections",

	"TLS_CERT_FILE": "Certificate file", "TLS_KEY_FILE": "Key file", "ACME_ENABLED": "Let's Encrypt",
	"ACME_EMAIL": "Let's Encrypt email", "ACME_STAGING": "Let's Encrypt staging",

	"MASTER_KEY": "Master key", "AUTH_FAIL_LIMIT": "Failed logins before a block", "AUTH_FAIL_WINDOW": "Failed login window",
	"AUTH_BLOCK_DURATION": "Block duration", "AUDIT_RETENTION_DAYS": "Journal retention, days",
	"METRICS_ALLOWED_NETWORKS": "Metrics networks", "TRUSTED_PROXIES": "Trusted proxies", "METRICS_TOKEN": "Metrics token",
}

// Title is the setting's name for people; the key when it has none.
func (d *Def) Title() string {
	if t, ok := titles[d.Key]; ok {
		return t
	}
	t := strings.ToLower(strings.ReplaceAll(d.Key, "_", " "))
	return strings.ToUpper(t[:1]) + t[1:]
}

var choices = map[string][]string{
	"LOG_LEVEL":        {"debug", "info", "warn", "error"},
	"OPENVPN_PROTO":    {"udp", "tcp"},
	"TUNNEL_TRANSPORT": {"udp", "aead", "tls"},
	"OIDC_LOGOUT":      {"app", "idp"},
	"ACME_ENABLED":     {"auto", "true", "false"},
}

// Choices are the values the setting takes, when it is one of a few.
func (d *Def) Choices() []string { return choices[d.Key] }

// liveRestart are settings marked Restart that apply by restarting only
// their part (a VPN daemon, the mesh node) when changed in the panel
// (cmd/vpngw: Config.OnChange); the other Restart settings need the whole
// gateway restarted.
var liveRestart = map[string]bool{"OPENVPN_PORT": true, "OPENVPN_PROTO": true, "OPENVPN_MTU": true, "IKEV2_KERNEL_LIBIPSEC": true}

// GatewayRestart reports whether a change takes effect only after the
// gateway restarts.
func (d *Def) GatewayRestart() bool {
	return d.Restart && !liveRestart[d.Key] && !strings.HasPrefix(d.Key, "TUNNEL_")
}
