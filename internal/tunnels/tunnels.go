// Package tunnels runs this gateway's mesh node and turns what it knows into
// routing: the links to the neighbours (configured in the environment or the
// panel), the networks this node exports to the mesh and who may use them,
// and, from the records of all nodes, which node each network is reached
// through, which nodes are internet exits and what other nodes may reach
// here.
package tunnels

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"vpngw/internal/config"
	"vpngw/internal/geoip"
	"vpngw/internal/mesh"
	"vpngw/internal/mesh/keys"
	"vpngw/internal/policy"
	"vpngw/internal/secret"
	"vpngw/internal/store"
)

// Peer is a neighbour: a node this one has a link with.
type Peer struct {
	Name      string
	PublicKey string
	Endpoint  string // where we connect, tried in order: "host:port, tls://host2:port"; empty = it connects to us
	Transport string // for endpoints without one; empty = TUNNEL_TRANSPORT
	PSK       string // empty = TUNNEL_PSK
	Disabled  bool
	Keepalive int
	Source    string // "env", "admin" (panel, join) or "auto" (linked by itself: autolink.go)
}

// Incoming reports whether the neighbour connects to us.
func (p *Peer) Incoming() bool { return strings.TrimSpace(p.Endpoint) == "" }

// Endpoints parses the neighbour's endpoints; def is TUNNEL_TRANSPORT.
func (p *Peer) Endpoints(def string) ([]mesh.Endpoint, error) {
	if p.Transport != "" {
		def = p.Transport
	}
	return mesh.ParseEndpoints(p.Endpoint, def)
}

// Interface returns the name of the neighbour's TUN.
func (p *Peer) Interface() string { return IfaceName(p.Name) }

// IfaceName derives the TUN name of a node: gp-<name>, at most 15 characters.
func IfaceName(name string) string { return mesh.IfaceName(name) }

// Allowance is a network another node may reach through this one.
type Allowance struct {
	Dev    string
	Prefix netip.Prefix
}

// Target is a node named as a gateway (vpnGateway, TUNNEL_TRANSIT_GATEWAY).
type Target struct {
	Name      string
	Dev       string
	Exit      bool // exports 0.0.0.0/0 to this node
	Reachable bool
}

// Manager owns the node.
type Manager struct {
	Cfg   *config.Config
	Store *store.Store
	Box   *secret.Box

	// OnChange is called after nodes, their interfaces or exports changed
	// so routing can be brought in line.
	OnChange func()
	// Audit, if set, records mesh events in the journal (nodes joining).
	Audit func(level, msg string)
	// LocalSessions, if set, lists this gateway's VPN sessions (for the
	// other nodes' maps and the session count in this node's record).
	LocalSessions func() []MeshSession
	// LocalUser, if set, finds this gateway's VPN session with a pool
	// address, for its paths through the mesh.
	LocalUser func(addr netip.Addr) (LocalUser, bool)
	// Logins, if set, lists the VPN logins of this gateway (for traces);
	// LoginSubject finds one.
	Logins func() []string
	// Groups, if set, lists the IdP groups this gateway knows (a group alone
	// is traced as the login "@group").
	Groups       func() []string
	LoginSubject func(login string) (Subject, error)
	// HostRoute, if set, looks an address up in the host's main table.
	HostRoute func(dst netip.Addr) RouteInfo
	// HostSource, if set, finds the host's interface and own address
	// towards an address (the address it masquerades to).
	HostSource func(dst netip.Addr) (string, netip.Addr)
	// HostKey, if set, gives the planner's key of a routed host (its
	// bucket in the firewall).
	HostKey func(addr netip.Addr) string
	// Pools, if set, returns this gateway's VPN client ranges in use (site
	// pools and group pools with sessions), announced to the mesh.
	Pools func() []netip.Prefix

	// Geo, if set, tells the countries of addresses on the map.
	Geo *geoip.DB

	history linkHistory
	rates   rateMeter // link throughput for the map
	hosts   hostCache // endpoint names resolved for the map

	// nodes replaces the running node's view in tests; testPeers answer
	// queries to other nodes' keys.
	nodes     func() []mesh.NodeStatus
	testPeers map[string]*Manager

	amu   sync.Mutex
	avail map[string]*availState // reachability history (failback hold)

	addr addrCache // the automatic overlay address (address.go)
	auto autoState // automatic links (autolink.go)

	mu      sync.Mutex
	node    *mesh.Node
	stop    chan struct{}
	lastErr string
	started time.Time
	kick    chan struct{}
	joinErr string // why TUNNEL_JOIN did not work (yet)

	joinMu   sync.Mutex // serialises joins of this node
	answerMu sync.Mutex // serialises answers to nodes joining (never held over the network)
}

const envPrefix = "TUNNEL_PEER_"

// peerFields are the TUNNEL_PEER_<NAME>_* settings.
var peerFields = []string{"PUBLIC_KEY", "ENDPOINT", "TRANSPORT", "PSK", "DISABLED", "KEEPALIVE"}

// removedFields are per-site settings of the time before the mesh, with what
// replaced them.
var removedFields = map[string]string{
	"SUBNETS": "each site announces its networks itself (TUNNEL_EXPORTS on that site)",
	"EXIT":    "an internet exit exports 0.0.0.0/0 (TUNNEL_EXPORTS on that site)",
	"ALLOW":   "this node exports its networks to the mesh (TUNNEL_EXPORTS here, TUNNEL_EXPORT_ACL for who may use them)",
	"ADDRESS": "every node has its own overlay address (TUNNEL_ADDRESS on that node)",
	"NAT":     "traffic always reaches other nodes with this node's overlay address",
}

// envPeers parses the neighbours declared in the environment and reports
// all problems (the gateway does not start with any).
func envPeers() ([]Peer, []string) {
	var problems []string
	fields := map[string]map[string]string{}
	environ := os.Environ()
	sort.Strings(environ)
	for _, kv := range environ {
		k, v, _ := strings.Cut(kv, "=")
		if !strings.HasPrefix(k, envPrefix) {
			continue
		}
		rest := strings.TrimPrefix(k, envPrefix)
		known := false
		for _, f := range peerFields {
			if name, ok := strings.CutSuffix(rest, "_"+f); ok && name != "" {
				if fields[name] == nil {
					fields[name] = map[string]string{}
				}
				fields[name][f] = strings.TrimSpace(v)
				known = true
				break
			}
		}
		if known {
			continue
		}
		removed := false
		for f, instead := range removedFields {
			if name, ok := strings.CutSuffix(rest, "_"+f); ok && name != "" {
				problems = append(problems, k+": no longer used: "+instead)
				removed = true
				break
			}
		}
		if removed {
			continue
		}
		msg := "unknown setting " + k + " (fields: " + strings.Join(peerFields, ", ") + ")"
		// The name and the field both may contain '_': try every split.
		var cands []string
		for j := 1; j < len(rest); j++ {
			if rest[j] == '_' {
				for _, f := range peerFields {
					cands = append(cands, rest[:j]+"_"+f)
				}
			}
		}
		if s := config.Suggest(rest, cands); s != "" {
			msg = "unknown setting " + k + " (did you mean " + envPrefix + s + "?)"
		}
		problems = append(problems, msg)
	}
	names := make([]string, 0, len(fields))
	for name := range fields {
		names = append(names, name)
	}
	sort.Strings(names)
	var out []Peer
	for _, name := range names {
		f := fields[name]
		pre := envPrefix + name + "_"
		bad := func(field string, err error) {
			problems = append(problems, fmt.Sprintf("%s%s: %v", pre, field, err))
		}
		if f["PUBLIC_KEY"] == "" {
			bad("PUBLIC_KEY", errors.New("required"))
		}
		p := Peer{Name: name, PublicKey: f["PUBLIC_KEY"], Endpoint: f["ENDPOINT"], Transport: f["TRANSPORT"], PSK: f["PSK"], Source: "env"}
		if v := f["DISABLED"]; v != "" {
			b, err := strconv.ParseBool(v)
			if err != nil {
				bad("DISABLED", errors.New("true or false"))
			}
			p.Disabled = b
		}
		if v := f["KEEPALIVE"]; v != "" {
			k, err := strconv.Atoi(v)
			if err != nil || k < 0 {
				bad("KEEPALIVE", errors.New("seconds, 0 or more"))
			}
			p.Keepalive = k
		}
		out = append(out, p)
	}
	return out, problems
}

// CheckEnv validates the tunnel settings and neighbours from the
// environment at startup, before the database is open: the same rules as
// for neighbours added in the panel.
func CheckEnv(cfg *config.Config, pools []netip.Prefix) []string {
	peers, problems := envPeers()
	for _, key := range []string{"TUNNEL_LISTEN", "TUNNEL_PUBLIC_ENDPOINTS"} {
		if v := cfg.Str(key); key == "TUNNEL_LISTEN" && config.ListenOff(v) {
			continue
		}
		if _, err := mesh.ParseEndpoints(cfg.Str(key), mesh.UDP); err != nil {
			problems = append(problems, key+": "+err.Error())
		}
	}
	if _, err := ParseExports(cfg.Str("TUNNEL_EXPORTS"), pools); err != nil {
		problems = append(problems, "TUNNEL_EXPORTS: "+err.Error())
	}
	if v := cfg.Str("TUNNEL_ADDRESS"); v != "" {
		if _, err := parseAddress(v); err != nil {
			problems = append(problems, "TUNNEL_ADDRESS: "+err.Error())
		}
	}
	if v := cfg.Str("TUNNEL_JOIN"); v != "" {
		if _, err := mesh.ParseInvitation(v); err != nil {
			problems = append(problems, "TUNNEL_JOIN: "+err.Error())
		}
	}
	for i, p := range peers {
		if p.PublicKey == "" {
			continue // reported as missing
		}
		pre := envPrefix + p.Name + ": "
		if err := checkPeer(p); err != nil {
			problems = append(problems, pre+err.Error())
			continue
		}
		for _, o := range peers[:i] {
			if err := conflict(p, o); err != nil {
				problems = append(problems, pre+err.Error())
			}
		}
	}
	return problems
}

// ParseExports parses TUNNEL_EXPORTS: IPv4 networks; 0.0.0.0/0 makes this
// node an internet exit. VPN pools cannot be exported.
func ParseExports(s string, pools []netip.Prefix) ([]netip.Prefix, error) {
	ps, err := parsePrefixes(s)
	if err != nil {
		return nil, err
	}
	for _, p := range ps {
		for _, pool := range pools {
			if p.Bits() > 0 && p.Overlaps(pool) {
				return nil, fmt.Errorf("%s overlaps the VPN pool %s", p, pool)
			}
		}
	}
	return ps, nil
}

func parsePrefixes(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, item := range config.SplitList(s) {
		pfx, err := netip.ParsePrefix(item)
		if err != nil || !pfx.Addr().Is4() {
			return nil, fmt.Errorf("%q: need IPv4 CIDR notation", item)
		}
		out = append(out, pfx.Masked())
	}
	return out, nil
}

func parseAddress(v string) (netip.Addr, error) {
	v = strings.TrimSuffix(v, "/32")
	a, err := netip.ParseAddr(v)
	if err != nil || !a.Is4() {
		return netip.Addr{}, errors.New("an IPv4 address")
	}
	return a, nil
}

// Exports returns what this node offers to the mesh (TUNNEL_EXPORTS).
func (m *Manager) Exports() []netip.Prefix {
	ps, _ := parsePrefixes(m.Cfg.Str("TUNNEL_EXPORTS"))
	return ps
}

// ACL returns the nodes that may use the exports (TUNNEL_EXPORT_ACL;
// empty = all).
func (m *Manager) ACL() []string { return config.SplitList(m.Cfg.Str("TUNNEL_EXPORT_ACL")) }

// aclAllows reports whether this node's ACL admits a node.
func (m *Manager) aclAllows(name, key string) bool {
	acl := m.ACL()
	if len(acl) == 0 {
		return true
	}
	for _, a := range acl {
		if a == "*" || strings.EqualFold(a, name) || a == key {
			return true
		}
	}
	return false
}

// Peers returns all neighbours: the environment's first, then the admin's.
func (m *Manager) Peers() []Peer {
	out, _ := envPeers() // problems stop the gateway at startup (CheckEnv)
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	db, err := m.Store.TunnelPeers()
	if err != nil {
		slog.Error("tunnel peers", "err", err)
	}
	for _, d := range db {
		p := Peer{Name: d.Name, PublicKey: d.PublicKey, Endpoint: d.Endpoint, Transport: d.Transport,
			Disabled: d.Disabled, Keepalive: d.Keepalive, Source: "admin"}
		if d.Auto {
			p.Source = sourceAuto
		}
		if len(d.PSK) > 0 {
			if b, err := m.Box.Open(d.PSK, "tunnel-psk:"+strings.ToLower(d.Name)); err == nil {
				p.PSK = string(b)
			}
		}
		out = append(out, p)
	}
	return out
}

// NodeAddress is this node's overlay address: TUNNEL_ADDRESS, or 10.255.x.y
// derived from the node key once and kept (auto), moved when another node
// has it (address.go).
func (m *Manager) NodeAddress() (pfx netip.Prefix, auto bool) {
	if a, err := parseAddress(m.Cfg.Str("TUNNEL_ADDRESS")); err == nil {
		return netip.PrefixFrom(a, 32), false
	}
	return netip.PrefixFrom(m.autoAddress(), 32), true
}

// Nodes returns the nodes of the mesh as the running node knows them (this
// one first); nil while it does not run.
func (m *Manager) Nodes() []mesh.NodeStatus {
	if m.nodes != nil {
		return m.nodes()
	}
	m.mu.Lock()
	n := m.node
	m.mu.Unlock()
	if n == nil {
		return nil
	}
	return n.Nodes()
}

// Find returns the node with this name or interface name
// (case-insensitive), as used in vpnGateway and TUNNEL_TRANSIT_GATEWAY.
// A node known but unreachable is found: its traffic is then dropped, not
// sent elsewhere.
func (m *Manager) Find(name string) (*Target, bool) {
	for _, s := range m.Nodes() {
		if s.Self {
			continue
		}
		if strings.EqualFold(s.Name, name) || strings.EqualFold(s.Iface, name) {
			return &Target{Name: s.Name, Dev: s.Iface, Exit: s.Exit && s.AllowsUs, Reachable: s.Reachable}, true
		}
	}
	return nil, false
}

// Exits returns the nodes that are internet exits for this one.
func (m *Manager) Exits() []string {
	var out []string
	for _, s := range m.Nodes() {
		if !s.Self && s.Exit && s.AllowsUs {
			out = append(out, s.Name)
		}
	}
	return out
}

// privateNets are not part of "the internet" an exit gives: other nodes
// reach them only where they are exported explicitly.
var privateNets = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/3"),
}

// reachable expands the exports into what other nodes may reach: 0.0.0.0/0
// is the internet (public addresses), other exports as they are.
func reachable(exports []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range exports {
		if p.Bits() == 0 {
			out = append(out, policy.Subtract([]netip.Prefix{p}, privateNets)...)
		} else {
			out = append(out, p)
		}
	}
	return out
}

// Allowances returns what other nodes may reach through this one: the
// exports (an exit: the internet, not this node's private networks), for
// every node the ACL admits.
func (m *Manager) Allowances() []Allowance {
	exports := reachable(m.Exports())
	if len(exports) == 0 {
		return nil
	}
	var out []Allowance
	for _, s := range m.Nodes() {
		if s.Self || s.Iface == "" || !m.aclAllows(s.Name, s.Key) {
			continue
		}
		for _, p := range exports {
			out = append(out, Allowance{Dev: s.Iface, Prefix: p})
		}
	}
	return out
}

// LocalNetworks returns this node's exports other than the internet: they
// always leave through the host's routes.
func (m *Manager) LocalNetworks() []netip.Prefix {
	var out []netip.Prefix
	for _, p := range m.Exports() {
		if p.Bits() > 0 {
			out = append(out, p)
		}
	}
	return out
}

// Validate checks a neighbour (with the others) before it is saved.
func (m *Manager) Validate(p Peer) error {
	if err := checkPeer(p); err != nil {
		return err
	}
	if p.PublicKey == m.PublicKey() {
		return errors.New("public key: this is this node's own key")
	}
	for _, o := range m.Peers() {
		if strings.EqualFold(o.Name, p.Name) {
			if o.Source == "env" {
				return errors.New("a site with this name comes from the environment")
			}
			continue
		}
		if err := conflict(p, o); err != nil {
			return err
		}
	}
	return nil
}

// checkPeer checks a neighbour's own settings.
func checkPeer(p Peer) error {
	if !mesh.ValidPeerName(p.Name) {
		return errors.New("name: letters, digits, '-' and '_' only, at most 32 characters")
	}
	if _, err := keys.ParsePublicKey(p.PublicKey); err != nil {
		return errors.New("public key: not a valid key (44 base64 characters, from the site's Tunnels page)")
	}
	if p.Transport != "" && !mesh.ValidTransport(p.Transport) {
		return errors.New("transport must be udp, aead or tls")
	}
	eps, err := p.Endpoints(mesh.UDP)
	if err != nil {
		return fmt.Errorf("address of the site: %v (use host:port, e.g. dc1.example.com:444, or several: dc1.example.com:444, tls://dc1-backup.example.com:8444)", err)
	}
	for _, e := range eps {
		if host, _, _ := net.SplitHostPort(e.Addr); host == "0.0.0.0" {
			return fmt.Errorf("address of the site %s: needs a host", e.Addr)
		}
	}
	return nil
}

// conflict reports a clash between two different neighbours.
func conflict(p, o Peer) error {
	if o.Interface() == p.Interface() {
		return fmt.Errorf("interface %s is already used by site %s; choose a more distinct name", p.Interface(), o.Name)
	}
	if o.PublicKey == p.PublicKey {
		return fmt.Errorf("public key already used by site %s", o.Name)
	}
	return nil
}

// Save stores an admin neighbour and applies it.
func (m *Manager) Save(p Peer) error {
	tp := &store.TunnelPeer{Name: p.Name, PublicKey: p.PublicKey, Endpoint: p.Endpoint, Transport: p.Transport,
		Disabled: p.Disabled, Keepalive: p.Keepalive, Auto: p.Source == sourceAuto}
	if p.PSK != "" {
		tp.PSK = m.Box.Seal([]byte(p.PSK), "tunnel-psk:"+strings.ToLower(p.Name))
	}
	if err := m.Store.SaveTunnelPeer(tp); err != nil {
		return err
	}
	m.Apply()
	return nil
}

// Delete removes an admin neighbour and applies the change.
func (m *Manager) Delete(name string) error {
	if err := m.Store.DeleteTunnelPeer(name); err != nil {
		return err
	}
	m.Apply()
	return nil
}

// privateKey returns the node key: TUNNEL_PRIVATE_KEY or a generated one
// kept encrypted in the database.
func (m *Manager) privateKey() (keys.PrivateKey, error) {
	if s := m.Cfg.Str("TUNNEL_PRIVATE_KEY"); s != "" {
		return keys.ParsePrivateKey(s)
	}
	const kv = kvPrivateKey
	if enc, err := m.Store.GetKV(kv); err == nil {
		raw, err := m.Box.Open(enc, kv)
		if err != nil {
			return keys.PrivateKey{}, err
		}
		return keys.ParsePrivateKey(string(raw))
	}
	k, err := keys.GeneratePrivateKey()
	if err != nil {
		return keys.PrivateKey{}, err
	}
	if err := m.Store.PutKV(kv, m.Box.Seal([]byte(k.String()), kv)); err != nil {
		return keys.PrivateKey{}, err
	}
	slog.Info("generated the tunnel node key", "public_key", k.Public().String())
	return k, nil
}

// SiteName is this node's name in the mesh: NODE_NAME, or the first label
// of VPN_HOSTNAME (letters, digits, '-' and '_').
func (m *Manager) SiteName() string { return m.Cfg.SiteName() }

// KeyConfigured reports whether the node key comes from TUNNEL_PRIVATE_KEY
// (then it cannot be regenerated here).
func (m *Manager) KeyConfigured() bool { return m.Cfg.Str("TUNNEL_PRIVATE_KEY") != "" }

// PublicKey returns this node's public key.
func (m *Manager) PublicKey() string {
	k, err := m.privateKey()
	if err != nil {
		return ""
	}
	return k.Public().String()
}

// Listen returns where this node accepts neighbours: TUNNEL_LISTEN, by
// default 0.0.0.0:444; nothing when it is off.
func (m *Manager) Listen() ([]mesh.Endpoint, error) {
	v := m.Cfg.Str("TUNNEL_LISTEN")
	if config.ListenOff(v) {
		return nil, nil
	}
	return mesh.ParseEndpoints(v, m.Cfg.Str("TUNNEL_TRANSPORT"))
}

// listenDefault reports whether TUNNEL_LISTEN is not set (its default is
// in use): then a port that cannot be opened does not stop the node.
func (m *Manager) listenDefault() bool {
	_, src := m.Cfg.Resolve("TUNNEL_LISTEN")
	return src == config.SourceDefault
}

// PublicEndpoints is how other nodes reach this one: TUNNEL_PUBLIC_ENDPOINTS,
// or VPN_HOSTNAME with the ports of TUNNEL_LISTEN.
func (m *Manager) PublicEndpoints() []mesh.Endpoint {
	if v := m.Cfg.Str("TUNNEL_PUBLIC_ENDPOINTS"); v != "" {
		eps, _ := mesh.ParseEndpoints(v, m.Cfg.Str("TUNNEL_TRANSPORT"))
		return eps
	}
	listen, _ := m.Listen()
	host := m.Cfg.Str("VPN_HOSTNAME")
	if host == "" {
		host = m.Cfg.Str("PORTAL_HOSTNAME")
	}
	var out []mesh.Endpoint
	for _, l := range listen {
		_, port, _ := net.SplitHostPort(l.Addr)
		out = append(out, mesh.Endpoint{Transport: l.Transport, Addr: net.JoinHostPort(host, port)})
	}
	return out
}

// Version is reported in this node's record.
var Version = "dev"

func (m *Manager) nodeConfig() (mesh.Config, error) {
	k, err := m.privateKey()
	if err != nil {
		return mesh.Config{}, fmt.Errorf("tunnel key: %w", err)
	}
	if !mesh.ValidTransport(m.Cfg.Str("TUNNEL_TRANSPORT")) {
		return mesh.Config{}, fmt.Errorf("TUNNEL_TRANSPORT must be udp, aead or tls")
	}
	listen, err := m.Listen()
	if err != nil {
		return mesh.Config{}, fmt.Errorf("TUNNEL_LISTEN: %w", err)
	}
	addr, _ := m.NodeAddress()
	var public []string
	for _, e := range m.PublicEndpoints() {
		public = append(public, e.String())
	}
	return mesh.Config{
		PrivateKey:   k,
		Name:         m.SiteName(),
		Version:      Version,
		Panel:        m.panelURL(),
		Address:      addr,
		AddressFixed: m.addressFixed(),
		PrevKey:      m.prevKey(),
		Exports:      m.Exports(),
		ACL:          m.ACL(),
		Public:       public,
		Sources:      m.Sources(),
		About:        m.About(),
		AutoLinks:    m.autoLinks(),
		MTU:          m.Cfg.Int("TUNNEL_MTU"),
		FwMark:       fwMark,
		Listen:       listen,
		ListenSoft:   m.listenDefault(),
		KnownPathMTU: m.knownPathMTU,
		OnPathMTU:    m.keepPathMTU,
		TLSHost:      "www.microsoft.com",
		MaxPad:       255,
		Cover:        true,
		DeadAfter:    m.Cfg.Dur("TUNNEL_DEAD_AFTER"),
		LogConns:     m.Cfg.Bool("TUNNEL_LOG_CONNECTIONS"),
		Logf:         func(f string, a ...any) { slog.Info(fmt.Sprintf(f, a...), "proc", "tunnels") },
	}, nil
}

// panelURL is this node's admin panel for the other nodes' operators.
func (m *Manager) panelURL() string {
	if m.Cfg.Str("PORTAL_HOSTNAME") == "" {
		return ""
	}
	return m.Cfg.PortalURL() + "/admin/"
}

// meshPeers converts the enabled neighbours for the node.
func (m *Manager) meshPeers(peers []Peer) []mesh.PeerConfig {
	def := m.Cfg.Str("TUNNEL_TRANSPORT")
	var out []mesh.PeerConfig
	for _, p := range peers {
		if p.Disabled {
			continue
		}
		pub, err := keys.ParsePublicKey(p.PublicKey)
		if err != nil {
			continue // validated before it was saved
		}
		psk := p.PSK
		if psk == "" {
			psk = m.Cfg.Str("TUNNEL_PSK")
		}
		key := mesh.DerivePSK(psk)
		if p.Source == sourceAuto {
			if key, err = m.autoPSK(pub); err != nil {
				slog.Error("automatic link", "node", p.Name, "err", err)
				continue
			}
		}
		eps, _ := p.Endpoints(def)
		out = append(out, mesh.PeerConfig{Name: p.Name, PublicKey: pub, PSK: key, Endpoints: eps,
			Interface: p.Interface(), Interval: time.Duration(p.Keepalive) * time.Second, TLSInsecure: m.Cfg.Bool("TUNNEL_TLS_INSECURE")})
	}
	return out
}

// Enabled reports whether a node is needed.
func (m *Manager) Enabled() bool {
	l, _ := m.Listen()
	return len(m.Peers()) > 0 || len(l) > 0
}

func warnRPFilter() {
	b, err := os.ReadFile("/proc/sys/net/ipv4/conf/all/rp_filter")
	if err == nil && strings.TrimSpace(string(b)) == "1" {
		slog.Warn("net.ipv4.conf.all.rp_filter is 1 (strict): replies from internet exits through tunnels are dropped; set it to 2 (loose) on the host")
	}
}

// Run keeps the node running until ctx ends: it starts when neighbours
// exist, restarts after failures and on Restart. Changes of TUNNEL_EXPORTS,
// TUNNEL_EXPORT_ACL, TUNNEL_TRANSIT_SOURCES and ROUTED_SOURCES apply at
// once.
func (m *Manager) Run(ctx context.Context) {
	m.mu.Lock()
	m.kick = make(chan struct{}, 1)
	m.mu.Unlock()
	warnRPFilter()
	go m.joinFromEnv(ctx)
	m.Cfg.OnChange(func(keys []string) {
		for _, k := range keys {
			switch k {
			case "TUNNEL_EXPORTS", "TUNNEL_EXPORT_ACL":
				m.applyExports()
			case "TUNNEL_TRANSIT_SOURCES", "ROUTED_SOURCES":
				m.ApplySources()
			case "NODE_COUNTRY", "TUNNEL_BANDWIDTH":
				m.applyAbout()
			}
		}
	})
	backoff := time.Second
	for ctx.Err() == nil {
		if !m.Enabled() {
			select {
			case <-ctx.Done():
				return
			case <-m.kick:
				continue
			}
		}
		start := time.Now()
		err := m.runOnce(ctx)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			m.setErr(err.Error())
			slog.Error("tunnel node stopped", "err", err, "retry", backoff.String())
		}
		if time.Since(start) > time.Minute {
			backoff = time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		case <-m.kick:
		}
		if backoff < 30*time.Second {
			backoff *= 2
		}
	}
}

// About is what this node's record tells about it: NODE_COUNTRY and
// TUNNEL_BANDWIDTH.
func (m *Manager) About() mesh.About {
	a := mesh.About{}
	if cc := strings.TrimSpace(m.Cfg.Str("NODE_COUNTRY")); config.CountryCode(cc) {
		a.Country = strings.ToUpper(cc)
	}
	if d, u, err := config.ParseBandwidth(m.Cfg.Str("TUNNEL_BANDWIDTH")); err == nil {
		a.Bandwidth = mesh.Bandwidth{Down: d, Up: u}
	}
	return a
}

func (m *Manager) applyAbout() {
	m.mu.Lock()
	n := m.node
	m.mu.Unlock()
	if n != nil {
		n.SetAbout(m.About())
	}
}

// applyExports gives the running node the current exports and ACL.
func (m *Manager) applyExports() {
	m.mu.Lock()
	n := m.node
	m.mu.Unlock()
	if n != nil {
		n.SetExports(m.Exports(), m.ACL())
	}
	if m.OnChange != nil {
		go m.OnChange()
	}
}

func (m *Manager) setErr(s string) {
	m.mu.Lock()
	m.lastErr = s
	m.mu.Unlock()
}

func (m *Manager) runOnce(ctx context.Context) error {
	cfg, err := m.nodeConfig()
	if err != nil {
		return err
	}
	n, err := mesh.New(cfg, m.meshPeers(m.Peers()))
	if err != nil {
		return err
	}
	stop := make(chan struct{})
	n.OnStarted = func() {
		m.mu.Lock()
		m.lastErr = ""
		m.started = time.Now()
		m.mu.Unlock()
		slog.Info("tunnel node started", "public_key", n.PublicKey().String(), "peers", len(m.Peers()))
		if m.OnChange != nil {
			go m.OnChange()
		}
	}
	n.OnChange = func() {
		if m.OnChange != nil {
			m.OnChange()
		}
		m.autoLink()
	}
	n.OnJoin = m.answerJoin
	n.OnQuery = m.handleQuery
	n.OnRekey = m.handleRekey
	m.mu.Lock()
	m.node, m.stop = n, stop
	m.mu.Unlock()
	errc := make(chan error, 1)
	go func() { errc <- n.Run(stop) }()
	go m.sampler(n, stop)
	var runErr error
	select {
	case <-ctx.Done():
		close(stop)
		runErr = <-errc
	case runErr = <-errc:
	}
	m.mu.Lock()
	if m.node == n {
		m.node, m.stop = nil, nil
	}
	m.mu.Unlock()
	if m.OnChange != nil {
		go m.OnChange()
	}
	return runErr
}

// sampler records the links' history and tells the node its session count
// until stop is closed.
func (m *Manager) sampler(n *mesh.Node, stop <-chan struct{}) {
	t := time.NewTicker(historyEvery)
	defer t.Stop()
	for {
		if m.LocalSessions != nil {
			n.SetSessions(len(m.LocalSessions()))
		}
		select {
		case <-stop:
			return
		case now := <-t.C:
			m.sample(now)
			m.checkAddress()
			m.autoLink()
		}
	}
}

// Restart stops the node; Run starts it again with fresh settings.
func (m *Manager) Restart() {
	m.mu.Lock()
	stop := m.stop
	m.stop = nil
	kick := m.kick
	m.mu.Unlock()
	if stop != nil {
		close(stop)
	}
	if kick != nil {
		select {
		case kick <- struct{}{}:
		default:
		}
	}
}

// Apply pushes the current neighbours to the running node without dropping
// the sessions of unchanged ones.
func (m *Manager) Apply() {
	m.mu.Lock()
	n := m.node
	m.mu.Unlock()
	if n == nil || !m.Enabled() {
		m.Restart() // starts the node if it was idle, stops it if no longer needed
		return
	}
	if err := n.SetPeers(m.meshPeers(m.Peers())); err != nil {
		slog.Error("apply tunnel peers", "err", err)
		m.setErr(err.Error())
	}
	if m.OnChange != nil {
		go m.OnChange()
	}
}

// PeerStatus is a neighbour with the live state of its link.
type PeerStatus struct {
	Peer
	Live      mesh.PeerStatus // from the node (empty while it is not running)
	State     string          // mesh.StateUp, StateDegraded, StateDown, StateWaiting or "disabled"
	Connected bool            // a session is up
	// From is the public address a connected incoming neighbour uses.
	From string
}

// Status describes the node.
type Status struct {
	Running   bool
	Error     string
	Since     time.Time
	PublicKey string
	Info      mesh.Info
	Peers     []PeerStatus
	Nodes     []mesh.NodeStatus // this node first
	Exits     []Exit            // where each network leaves under the gateway rules
	Rejects   []mesh.Reject
	Refused   map[string]uint64 // refused attempts by kind since the node started
	JoinError string            // why TUNNEL_JOIN did not work (yet)
}

// Status returns the node, its links and the mesh.
func (m *Manager) Status() Status {
	m.mu.Lock()
	n := m.node
	st := Status{Running: n != nil, Error: m.lastErr, Since: m.started, JoinError: m.joinErr}
	m.mu.Unlock()
	st.PublicKey = m.PublicKey()
	live := map[string]mesh.PeerStatus{}
	if n != nil {
		st.Info = n.Info()
		st.Rejects = n.Rejects()
		st.Refused = n.RefusedTotals()
		st.Nodes = n.Nodes()
		for _, ps := range n.Peers() {
			live[ps.Name] = ps
		}
	}
	st.Exits = m.Planner().Exits()
	for _, p := range m.Peers() {
		ps := PeerStatus{Peer: p, Live: live[p.Name]}
		switch {
		case p.Disabled:
			ps.State = "disabled"
		case ps.Live.State == "":
			ps.State = mesh.StateDown
		default:
			ps.State = ps.Live.State
		}
		ps.Connected = ps.State == mesh.StateUp || ps.State == mesh.StateDegraded
		for _, l := range ps.Live.Links {
			if l.Direction == "in" {
				ps.From = l.Remote
				if h, _, err := net.SplitHostPort(l.Remote); err == nil {
					ps.From = h
				}
			}
		}
		st.Peers = append(st.Peers, ps)
	}
	return st
}

// RemoteConfig returns the environment for a neighbour's gateway to link
// with this one. What each side offers is announced in the mesh, so only
// the link itself is set up.
func (m *Manager) RemoteConfig(p Peer) string {
	var b strings.Builder
	var eps []string
	for _, e := range m.PublicEndpoints() {
		eps = append(eps, e.String())
	}
	name := strings.ToUpper(strings.ReplaceAll(m.SiteName(), "-", "_"))
	pre := "TUNNEL_PEER_" + name + "_"
	line := func(key, value, comment string) {
		fmt.Fprintf(&b, "%s: %s", key, value)
		if comment != "" {
			b.WriteString("   # " + comment)
		}
		b.WriteString("\n")
	}
	fmt.Fprintf(&b, "# environment of site %s (vpngw) to link it with this gateway (%s)\n", p.Name, m.SiteName())
	line(pre+"PUBLIC_KEY", m.PublicKey(), "")
	if p.Incoming() {
		if len(eps) > 0 {
			line(pre+"ENDPOINT", strconv.Quote(strings.Join(eps, ", ")), "")
		} else {
			line(pre+"ENDPOINT", `"<this gateway:port>"`, "set TUNNEL_LISTEN here first")
		}
	} else {
		b.WriteString("# this gateway connects to the site: the site needs TUNNEL_LISTEN\n")
	}
	if p.Transport != "" {
		line(pre+"TRANSPORT", p.Transport, "")
	}
	line("TUNNEL_PSK", `"<the shared PSK>"`, "")
	line("TUNNEL_MTU", strconv.Itoa(m.Cfg.Int("TUNNEL_MTU")), "")
	b.WriteString("# what the site offers to the mesh: TUNNEL_EXPORTS (its networks; 0.0.0.0/0 = internet exit)\n")
	return b.String()
}
