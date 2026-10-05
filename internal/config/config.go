// Package config defines every tunable setting of the gateway.
//
// A setting is resolved in this order: value saved from the admin panel,
// environment variable, built-in default.
package config

import (
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Kind describes how a setting value is parsed and rendered.
type Kind int

const (
	String Kind = iota
	Int
	Bool
	Duration
	Secret
)

// Def is the static definition of a setting.
type Def struct {
	Key      string
	Default  string
	Kind     Kind
	Required bool
	Group    string
	Help     string
	// Restart means the change takes effect after the affected backend
	// (or the whole container) restarts.
	Restart bool
}

// Defs lists all settings. The key doubles as the environment variable name.
var Defs = []Def{
	{Key: "VPN_HOSTNAME", Group: "General", Help: "Public DNS name of the VPN endpoint (certificate name, IKEv2 identity). Empty: PORTAL_HOSTNAME.", Restart: true},
	{Key: "VPN_ENDPOINTS", Group: "General", Help: "More addresses clients may connect to, comma separated, optionally labelled: Riga=vpn-riga.example.com, vpn2.example.com. VPN_HOSTNAME is always first. The certificate must cover them for AnyConnect and IKEv2."},
	{Key: "PORTAL_HOSTNAME", Required: true, Group: "General", Help: "DNS name of the portal and admin panel. If equal to VPN_HOSTNAME (with VPN enabled) the portal listens on PORTAL_PORT.", Restart: true},
	{Key: "PORTAL_PORT", Default: "8443", Kind: Int, Group: "General", Help: "HTTPS port of the portal/admin panel when it does not share 443 with AnyConnect: always without OIDC (tunnels only), or when PORTAL_HOSTNAME equals VPN_HOSTNAME.", Restart: true},
	{Key: "DATA_DIR", Default: "/data", Group: "General", Help: "State directory (database, keys, generated configs).", Restart: true},
	{Key: "LOG_LEVEL", Default: "info", Group: "General", Help: "debug, info, warn or error."},
	{Key: "DEV_MODE", Default: "false", Kind: Bool, Group: "General", Help: "Development mode: self-signed certificates are acceptable.", Restart: true},

	{Key: "OIDC_ISSUER", Group: "OIDC", Help: "Issuer URL (discovery is fetched from <issuer>/.well-known/openid-configuration). Empty: no VPN for users (AnyConnect, OpenVPN, IKEv2 off) — only tunnels to remote sites.", Restart: true},
	{Key: "OIDC_CLIENT_ID", Group: "OIDC", Help: "Required with OIDC_ISSUER.", Restart: true},
	{Key: "OIDC_CLIENT_SECRET", Kind: Secret, Group: "OIDC", Help: "Required with OIDC_ISSUER.", Restart: true},
	{Key: "OIDC_ID_TOKEN_DECRYPTION_KEY", Kind: Secret, Group: "OIDC", Help: "PEM private key (or file path) when the IdP encrypts ID tokens (JWE). Better: disable ID token encryption in the IdP.", Restart: true},
	{Key: "OIDC_SCOPES_EXTRA", Group: "OIDC", Help: "Additional scopes, space separated (for example: groups)."},
	{Key: "OIDC_USERNAME_CLAIM", Default: "preferred_username", Group: "OIDC"},
	{Key: "OIDC_GROUPS_CLAIM", Default: "groups", Group: "OIDC"},
	{Key: "OIDC_ROUTES_CLAIM", Default: "vpn", Group: "OIDC", Help: "Claim with per-group routes: {group: {vpnRoutes: [...], vpnGateway: ...}} or a plain CIDR array."},
	{Key: "OIDC_REVALIDATE_INTERVAL", Default: "5m", Kind: Duration, Group: "OIDC", Help: "How often every session is refreshed against the IdP."},
	{Key: "OIDC_GRACE_PERIOD", Default: "15m", Kind: Duration, Group: "OIDC", Help: "How long sessions survive while the IdP is unreachable."},
	{Key: "OIDC_MAX_CONCURRENCY", Default: "10", Kind: Int, Group: "OIDC", Help: "Maximum parallel refresh requests."},
	{Key: "OIDC_INTROSPECTION", Default: "false", Kind: Bool, Group: "OIDC", Help: "Also check access tokens with RFC 7662 introspection."},
	{Key: "ADMIN_GROUP", Group: "OIDC", Help: "IdP group whose members may use the admin panel. Required with OIDC_ISSUER."},
	{Key: "ADMIN_MAX_AUTH_AGE", Default: "12h", Kind: Duration, Group: "OIDC", Help: "Admin actions require an IdP login not older than this."},

	{Key: "EMERGENCY_USER", Required: true, Group: "Emergency admin", Help: "Local administrator that works without the IdP (portal and all VPN protocols).", Restart: true},
	{Key: "EMERGENCY_PASS", Required: true, Kind: Secret, Group: "Emergency admin", Restart: true},
	{Key: "EMERGENCY_ROUTES", Default: "0.0.0.0/0", Group: "Emergency admin", Help: "Networks the emergency admin may reach."},
	{Key: "EMERGENCY_GATEWAY", Group: "Emergency admin", Help: "vpnGateway of the emergency admin: a tunnel peer for its internet. Empty: the host's default gateway."},

	{Key: "VPN_POOLS", Default: "anyconnect=10.250.0.0/20,openvpn=10.250.16.0/20,ikev2=10.250.32.0/20", Group: "Network", Help: "Client address pool per protocol.", Restart: true},
	{Key: "VPN_EGRESS_IFACE", Group: "Network", Help: "Interface for NAT of tunnel traffic. Empty: interface of the default route."},
	{Key: "VPN_DNS", Group: "Network", Help: "Default DNS servers pushed to clients when the route profile has none (comma separated)."},
	{Key: "VPN_DNS_DOMAIN", Group: "Network", Help: "Default DNS search domain."},
	{Key: "CLIENT_TO_CLIENT", Default: "false", Kind: Bool, Group: "Network", Help: "Allow traffic between VPN clients."},
	{Key: "DOCKER_COMPAT", Default: "true", Kind: Bool, Group: "Network", Help: "Add ACCEPT rules for VPN pools to the DOCKER-USER chain when Docker blocks forwarding."},
	{Key: "SESSION_LIMIT", Default: "3", Kind: Int, Group: "Network", Help: "Maximum simultaneous VPN sessions per user."},
	{Key: "ANYCONNECT_ROUTE_LIMIT", Default: "200", Kind: Int, Group: "Network", Help: "Maximum split routes for AnyConnect; more are aggregated."},

	{Key: "ENABLE_ANYCONNECT", Default: "true", Kind: Bool, Group: "Protocols", Restart: true},
	{Key: "ENABLE_OPENVPN", Default: "true", Kind: Bool, Group: "Protocols", Restart: true},
	{Key: "ENABLE_IKEV2", Default: "true", Kind: Bool, Group: "Protocols", Restart: true},
	{Key: "OPENVPN_PORT", Default: "1194", Kind: Int, Group: "Protocols", Restart: true},
	{Key: "IKEV2_LOCAL_ID", Default: "auto", Group: "Protocols", Help: "IKEv2 server identity. auto: VPN_HOSTNAME if the certificate names it exactly, otherwise a non-wildcard name from the certificate."},
	{Key: "IKEV2_KERNEL_LIBIPSEC", Default: "false", Kind: Bool, Group: "Protocols", Help: "Use userspace IPsec (kernel-libipsec) instead of the host XFRM.", Restart: true},

	{Key: "TUNNEL_PRIVATE_KEY", Kind: Secret, Group: "Tunnels", Help: "X25519 key of this goproxy node (base64). Empty: generated and kept encrypted in the database.", Restart: true},
	{Key: "TUNNEL_ADDRESS", Default: "10.255.250.1/32", Group: "Tunnels", Help: "Address of the node TUN; remote sites see VPN clients behind it when a peer has NAT.", Restart: true},
	{Key: "TUNNEL_LISTEN", Group: "Tunnels", Help: "Accept remote sites on this address (e.g. 0.0.0.0:444). Empty: only connect to peers with an endpoint.", Restart: true},
	{Key: "TUNNEL_TRANSPORT", Default: "udp", Group: "Tunnels", Help: "udp, aead or tls: listener transport and default for peers.", Restart: true},
	{Key: "TUNNEL_PSK", Kind: Secret, Group: "Tunnels", Help: "Default pre-shared key for peers.", Restart: true},
	{Key: "TUNNEL_MTU", Default: "1320", Kind: Int, Group: "Tunnels", Restart: true},
	{Key: "TUNNEL_IFNAME", Default: "gp0", Group: "Tunnels", Help: "Name of the node TUN (peers get gp-<name> each).", Restart: true},
	{Key: "TUNNEL_TLS_INSECURE", Default: "true", Kind: Bool, Group: "Tunnels", Help: "Accept self-signed certificates of tls peers.", Restart: true},
	{Key: "TUNNEL_TRANSIT_SOURCES", Group: "Tunnels", Help: "Source networks whose forwarded traffic (devices using this host as gateway) is routed into the tunnels to the peers' subnets, e.g. 192.168.10.0/24. The host's own traffic is never routed into tunnels."},
	{Key: "TUNNEL_LOG_CONNECTIONS", Default: "false", Kind: Bool, Group: "Tunnels", Help: "Log every new connection through the tunnels.", Restart: true},

	{Key: "TLS_CERT_FILE", Group: "Certificates", Help: "PEM certificate chain. Empty: <DATA_DIR>/tls/tls.crt. Watched for changes."},
	{Key: "TLS_KEY_FILE", Group: "Certificates", Help: "PEM private key. Empty: <DATA_DIR>/tls/tls.key."},
	{Key: "ACME_ENABLED", Default: "false", Group: "Certificates", Help: "true: get a Let's Encrypt certificate (HTTP-01 on port 80) when no certificate file is present; auto: the same unless DEV_MODE."},
	{Key: "ACME_EMAIL", Group: "Certificates"},
	{Key: "ACME_STAGING", Default: "false", Kind: Bool, Group: "Certificates"},

	{Key: "MASTER_KEY", Kind: Secret, Group: "Security", Help: "32-byte key (base64 or hex). Generated in <DATA_DIR>/master.key when empty.", Restart: true},
	{Key: "AUTH_FAIL_LIMIT", Default: "10", Kind: Int, Group: "Security", Help: "Failed VPN logins per user or IP before blocking."},
	{Key: "AUTH_FAIL_WINDOW", Default: "5m", Kind: Duration, Group: "Security"},
	{Key: "AUTH_BLOCK_DURATION", Default: "15m", Kind: Duration, Group: "Security"},
	{Key: "AUDIT_RETENTION_DAYS", Default: "90", Kind: Int, Group: "Security"},
	{Key: "METRICS_TOKEN", Kind: Secret, Group: "Security", Help: "Bearer token for /metrics from non-local addresses."},
}

var defIndex = func() map[string]*Def {
	m := make(map[string]*Def, len(Defs))
	for i := range Defs {
		m[Defs[i].Key] = &Defs[i]
	}
	return m
}()

// Lookup returns the definition of key.
func Lookup(key string) (*Def, bool) {
	d, ok := defIndex[key]
	return d, ok
}

// Source tells where a resolved value came from.
type Source string

const (
	SourceDefault Source = "default"
	SourceEnv     Source = "env"
	SourceAdmin   Source = "admin"
)

// Config holds resolved settings. It is safe for concurrent use.
type Config struct {
	mu       sync.RWMutex
	env      map[string]string
	override map[string]string
	onChange []func(keys []string)
}

// New builds a Config from the process environment.
func New() *Config {
	env := map[string]string{}
	for _, d := range Defs {
		if v, ok := os.LookupEnv(d.Key); ok {
			env[d.Key] = strings.TrimSpace(v)
		}
	}
	return &Config{env: env, override: map[string]string{}}
}

// NewFromMap builds a Config with explicit environment values (tests).
func NewFromMap(env map[string]string) *Config {
	c := &Config{env: map[string]string{}, override: map[string]string{}}
	for k, v := range env {
		c.env[k] = v
	}
	return c
}

// SetOverrides replaces admin overrides (loaded from the database).
func (c *Config) SetOverrides(m map[string]string) {
	c.mu.Lock()
	c.override = map[string]string{}
	for k, v := range m {
		if _, ok := defIndex[k]; ok {
			c.override[k] = v
		}
	}
	c.mu.Unlock()
}

// OnChange registers a callback for admin changes.
func (c *Config) OnChange(fn func(keys []string)) {
	c.mu.Lock()
	c.onChange = append(c.onChange, fn)
	c.mu.Unlock()
}

// Apply sets (value != nil) or clears (nil) admin overrides and notifies listeners.
func (c *Config) Apply(changes map[string]*string) error {
	for k, v := range changes {
		d, ok := defIndex[k]
		if !ok {
			return fmt.Errorf("unknown setting %s", k)
		}
		if v != nil {
			if err := Validate(d, *v); err != nil {
				return fmt.Errorf("%s: %w", k, err)
			}
		}
	}
	c.mu.Lock()
	keys := make([]string, 0, len(changes))
	for k, v := range changes {
		if v == nil {
			delete(c.override, k)
		} else {
			c.override[k] = *v
		}
		keys = append(keys, k)
	}
	cbs := append([]func([]string){}, c.onChange...)
	c.mu.Unlock()
	sort.Strings(keys)
	for _, fn := range cbs {
		fn(keys)
	}
	return nil
}

// Validate checks that v parses as the setting's kind.
func Validate(d *Def, v string) error {
	if v == "" {
		if d.Required {
			return fmt.Errorf("value required")
		}
		return nil
	}
	switch d.Kind {
	case Int:
		_, err := strconv.Atoi(v)
		return err
	case Bool:
		_, err := strconv.ParseBool(v)
		return err
	case Duration:
		_, err := time.ParseDuration(v)
		return err
	}
	if d.Key == "VPN_POOLS" {
		_, err := ParsePools(v)
		return err
	}
	if d.Key == "TUNNEL_TRANSIT_SOURCES" {
		for _, item := range SplitList(v) {
			if p, err := netip.ParsePrefix(item); err != nil || !p.Addr().Is4() {
				return fmt.Errorf("%q: need IPv4 CIDRs", item)
			}
		}
		return nil
	}
	if d.Key == "VPN_ENDPOINTS" {
		_, err := ParseEndpoints(v)
		return err
	}
	return nil
}

// Resolve returns the value and its source.
func (c *Config) Resolve(key string) (string, Source) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if v, ok := c.override[key]; ok {
		return v, SourceAdmin
	}
	if v, ok := c.env[key]; ok && v != "" {
		return v, SourceEnv
	}
	if d, ok := defIndex[key]; ok {
		return d.Default, SourceDefault
	}
	return "", SourceDefault
}

// EnvValue returns the environment value of key, if set.
func (c *Config) EnvValue(key string) (string, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	v, ok := c.env[key]
	return v, ok && v != ""
}

func (c *Config) Str(key string) string {
	v, _ := c.Resolve(key)
	if v == "" && key == "VPN_HOSTNAME" {
		v, _ = c.Resolve("PORTAL_HOSTNAME")
	}
	return v
}

// VPNEnabled reports whether user VPN (OIDC sign-in with AnyConnect,
// OpenVPN and IKEv2) is configured. Without it only tunnels run.
func (c *Config) VPNEnabled() bool { return c.Str("OIDC_ISSUER") != "" }

func (c *Config) Int(key string) int {
	v, _ := c.Resolve(key)
	n, err := strconv.Atoi(v)
	if err != nil {
		n, _ = strconv.Atoi(defIndex[key].Default)
	}
	return n
}

func (c *Config) Bool(key string) bool {
	v, _ := c.Resolve(key)
	b, err := strconv.ParseBool(v)
	if err != nil {
		b, _ = strconv.ParseBool(defIndex[key].Default)
	}
	return b
}

func (c *Config) Dur(key string) time.Duration {
	v, _ := c.Resolve(key)
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		d, _ = time.ParseDuration(defIndex[key].Default)
	}
	return d
}

// List splits a comma/space separated setting.
func (c *Config) List(key string) []string { return SplitList(c.Str(key)) }

// SplitList splits on commas and whitespace, dropping empty items.
func SplitList(s string) []string {
	f := strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' || r == ';' })
	out := f[:0]
	for _, x := range f {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

// CheckRequired returns the missing required settings.
func (c *Config) CheckRequired() []string {
	var missing []string
	for _, d := range Defs {
		if d.Required && c.Str(d.Key) == "" {
			missing = append(missing, d.Key)
		}
	}
	if c.VPNEnabled() {
		for _, k := range []string{"OIDC_CLIENT_ID", "OIDC_CLIENT_SECRET", "ADMIN_GROUP"} {
			if c.Str(k) == "" {
				missing = append(missing, k+" (required with OIDC_ISSUER)")
			}
		}
	}
	return missing
}

// Protocols.
const (
	AnyConnect = "anyconnect"
	OpenVPN    = "openvpn"
	IKEv2      = "ikev2"
)

// Protocols lists protocol identifiers in display order.
var Protocols = []string{AnyConnect, OpenVPN, IKEv2}

// ProtocolTitle returns a human readable protocol name.
func ProtocolTitle(p string) string {
	switch p {
	case AnyConnect:
		return "AnyConnect"
	case OpenVPN:
		return "OpenVPN"
	case IKEv2:
		return "IKEv2"
	}
	return p
}

// ParsePools parses "proto=cidr,..." into a map.
func ParsePools(s string) (map[string]netip.Prefix, error) {
	out := map[string]netip.Prefix{
		AnyConnect: netip.MustParsePrefix("10.250.0.0/20"),
		OpenVPN:    netip.MustParsePrefix("10.250.16.0/20"),
		IKEv2:      netip.MustParsePrefix("10.250.32.0/20"),
	}
	for _, item := range SplitList(s) {
		k, v, ok := strings.Cut(item, "=")
		if !ok {
			return nil, fmt.Errorf("pool %q: expected proto=cidr", item)
		}
		k = strings.ToLower(strings.TrimSpace(k))
		if _, known := out[k]; !known {
			return nil, fmt.Errorf("pool %q: unknown protocol", k)
		}
		p, err := netip.ParsePrefix(strings.TrimSpace(v))
		if err != nil || !p.Addr().Is4() {
			return nil, fmt.Errorf("pool %q: invalid IPv4 prefix", v)
		}
		if p.Bits() > 29 {
			return nil, fmt.Errorf("pool %q: prefix too small", v)
		}
		out[k] = p.Masked()
	}
	ps := []netip.Prefix{out[AnyConnect], out[OpenVPN], out[IKEv2]}
	for i := range ps {
		for j := i + 1; j < len(ps); j++ {
			if ps[i].Overlaps(ps[j]) {
				return nil, fmt.Errorf("pools %s and %s overlap", ps[i], ps[j])
			}
		}
	}
	return out, nil
}

// Pools returns the configured pools.
func (c *Config) Pools() map[string]netip.Prefix {
	p, err := ParsePools(c.Str("VPN_POOLS"))
	if err != nil {
		p, _ = ParsePools("")
	}
	return p
}

// PortalSeparatePort reports whether the portal needs its own port: port
// 443 also serves AnyConnect, and both use the same name.
func (c *Config) PortalSeparatePort() bool {
	return c.VPNEnabled() && c.Bool("ENABLE_ANYCONNECT") && strings.EqualFold(c.Str("PORTAL_HOSTNAME"), c.Str("VPN_HOSTNAME"))
}

// PortalPort is the port the portal listens on; 443 means it shares port
// 443 with AnyConnect through the SNI router. Without user VPN nothing needs
// 443, so the portal stays on PORTAL_PORT.
func (c *Config) PortalPort() int {
	if !c.VPNEnabled() || c.PortalSeparatePort() {
		return c.Int("PORTAL_PORT")
	}
	return 443
}

// PortalURL is the external base URL of the portal.
func (c *Config) PortalURL() string {
	h := c.Str("PORTAL_HOSTNAME")
	if p := c.PortalPort(); p != 443 {
		return fmt.Sprintf("https://%s:%d", h, p)
	}
	return "https://" + h
}

// Endpoint is an address clients connect to.
type Endpoint struct {
	Label string
	Host  string
}

// ParseEndpoints parses VPN_ENDPOINTS ("label=host" or "host" items).
func ParseEndpoints(s string) ([]Endpoint, error) {
	var out []Endpoint
	for _, item := range strings.Split(s, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		label, host, ok := strings.Cut(item, "=")
		if !ok {
			label, host = "", item
		}
		host = strings.ToLower(strings.TrimSpace(host))
		if !validHost(host) {
			return nil, fmt.Errorf("endpoint %q: not a host name or IPv4 address", host)
		}
		out = append(out, Endpoint{Label: strings.TrimSpace(label), Host: host})
	}
	return out, nil
}

func validHost(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	if a, err := netip.ParseAddr(h); err == nil {
		return a.Is4()
	}
	for _, part := range strings.Split(h, ".") {
		if part == "" || len(part) > 63 {
			return false
		}
		for _, r := range part {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}

// Endpoints returns VPN_HOSTNAME followed by the extra endpoints, without duplicates.
func (c *Config) Endpoints() []Endpoint {
	out := []Endpoint{{Host: strings.ToLower(c.Str("VPN_HOSTNAME"))}}
	extra, _ := ParseEndpoints(c.Str("VPN_ENDPOINTS"))
	for _, e := range extra {
		if e.Host == out[0].Host {
			if e.Label != "" {
				out[0].Label = e.Label
			}
			continue
		}
		dup := false
		for _, o := range out {
			dup = dup || o.Host == e.Host
		}
		if !dup {
			out = append(out, e)
		}
	}
	return out
}

// TransitSources returns TUNNEL_TRANSIT_SOURCES.
func (c *Config) TransitSources() []netip.Prefix {
	var out []netip.Prefix
	for _, item := range c.List("TUNNEL_TRANSIT_SOURCES") {
		if p, err := netip.ParsePrefix(item); err == nil && p.Addr().Is4() {
			out = append(out, p.Masked())
		}
	}
	return out
}

// DNS returns the default DNS servers.
func (c *Config) DNS() []netip.Addr {
	var out []netip.Addr
	for _, s := range c.List("VPN_DNS") {
		if a, err := netip.ParseAddr(s); err == nil && a.Is4() {
			out = append(out, a)
		}
	}
	return out
}
