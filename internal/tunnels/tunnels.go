// Package tunnels runs the embedded goproxy node that links this gateway
// with remote sites (data centers). Every peer gets a TUN of its own
// (gp-<name>); the subnets configured for a peer are routed into it for VPN
// clients, and a peer can be the internet exit of clients whose vpnGateway
// names it.
package tunnels

import (
	"context"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"vpngw/internal/config"
	gpconfig "vpngw/internal/goproxy/config"
	"vpngw/internal/goproxy/keys"
	"vpngw/internal/goproxy/node"
	"vpngw/internal/secret"
	"vpngw/internal/store"
)

// Peer is a remote site.
type Peer struct {
	Name      string
	PublicKey string
	Endpoint  string // host:port to connect to; empty = the site connects to us
	Transport string // empty = TUNNEL_TRANSPORT
	PSK       string // empty = TUNNEL_PSK
	Subnets   []netip.Prefix
	Exit      bool // may be used as an internet exit (accepts any source back)
	NAT       bool // clients appear at the site with this node's address
	Disabled  bool
	Keepalive int
	Source    string // "env" or "admin"
}

// Interface returns the name of the peer's TUN.
func (p *Peer) Interface() string { return IfaceName(p.Name) }

// IfaceName derives the interface name of a peer: gp-<name>, at most 15 characters.
func IfaceName(name string) string {
	n := strings.ToLower(strings.NewReplacer("_", "-").Replace(name))
	if len(n) > 12 {
		n = n[:12]
	}
	return "gp-" + n
}

// Route is a subnet routed into a peer's interface.
type Route struct {
	Prefix netip.Prefix
	Peer   string
	Dev    string
}

// Manager owns the node.
type Manager struct {
	Cfg   *config.Config
	Store *store.Store
	Box   *secret.Box
	Dir   string // goproxy data directory

	// OnChange is called after peers or their interfaces changed so routing
	// can be brought in line.
	OnChange func()

	mu      sync.Mutex
	node    *node.Node
	stop    chan struct{}
	done    chan struct{}
	lastErr string
	started time.Time
	kick    chan struct{}
}

const envPrefix = "TUNNEL_PEER_"

// envPeers parses TUNNEL_PEER_<NAME>_<FIELD> variables.
func envPeers() ([]Peer, error) {
	fields := map[string]map[string]string{}
	for _, kv := range os.Environ() {
		k, v, _ := strings.Cut(kv, "=")
		if !strings.HasPrefix(k, envPrefix) {
			continue
		}
		rest := strings.TrimPrefix(k, envPrefix)
		for _, f := range []string{"PUBLIC_KEY", "ENDPOINT", "TRANSPORT", "PSK", "SUBNETS", "EXIT", "NAT", "DISABLED", "KEEPALIVE"} {
			if name, ok := strings.CutSuffix(rest, "_"+f); ok && name != "" {
				if fields[name] == nil {
					fields[name] = map[string]string{}
				}
				fields[name][f] = strings.TrimSpace(v)
			}
		}
	}
	var out []Peer
	for name, f := range fields {
		if f["PUBLIC_KEY"] == "" {
			return nil, fmt.Errorf("%s%s_PUBLIC_KEY is required", envPrefix, name)
		}
		p := Peer{Name: name, PublicKey: f["PUBLIC_KEY"], Endpoint: f["ENDPOINT"], Transport: f["TRANSPORT"], PSK: f["PSK"],
			Exit: isTrue(f["EXIT"]), NAT: f["NAT"] == "" || isTrue(f["NAT"]), Disabled: isTrue(f["DISABLED"]), Source: "env"}
		p.Keepalive, _ = strconv.Atoi(f["KEEPALIVE"])
		for _, s := range config.SplitList(f["SUBNETS"]) {
			pfx, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("%s%s_SUBNETS: %w", envPrefix, name, err)
			}
			p.Subnets = append(p.Subnets, pfx.Masked())
		}
		out = append(out, p)
	}
	return out, nil
}

func isTrue(s string) bool {
	b, _ := strconv.ParseBool(s)
	return b
}

// Peers returns all peers: the environment's first, then the admin's.
func (m *Manager) Peers() []Peer {
	out, err := envPeers()
	if err != nil {
		slog.Error("tunnel peers from environment", "err", err)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	db, err := m.Store.TunnelPeers()
	if err != nil {
		slog.Error("tunnel peers", "err", err)
	}
	for _, d := range db {
		p := Peer{Name: d.Name, PublicKey: d.PublicKey, Endpoint: d.Endpoint, Transport: d.Transport, Exit: d.Exit, NAT: d.NAT,
			Disabled: d.Disabled, Keepalive: d.Keepalive, Source: "admin"}
		if len(d.PSK) > 0 {
			if b, err := m.Box.Open(d.PSK, "tunnel-psk:"+strings.ToLower(d.Name)); err == nil {
				p.PSK = string(b)
			}
		}
		for _, s := range d.Subnets {
			if pfx, err := netip.ParsePrefix(s); err == nil {
				p.Subnets = append(p.Subnets, pfx.Masked())
			}
		}
		out = append(out, p)
	}
	return out
}

// Find returns the enabled peer with a name (case-insensitive).
func (m *Manager) Find(name string) (*Peer, bool) {
	for _, p := range m.Peers() {
		if strings.EqualFold(p.Name, name) && !p.Disabled {
			pp := p
			return &pp, true
		}
	}
	return nil, false
}

// Routes returns the subnets of enabled peers.
func (m *Manager) Routes() []Route {
	var out []Route
	for _, p := range m.Peers() {
		if p.Disabled {
			continue
		}
		for _, s := range p.Subnets {
			out = append(out, Route{Prefix: s, Peer: p.Name, Dev: p.Interface()})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Prefix.String() < out[j].Prefix.String() })
	return out
}

// Validate checks a peer (with the others) before it is saved.
func (m *Manager) Validate(p Peer, pools []netip.Prefix) error {
	if !gpconfig.ValidPeerName(p.Name) {
		return errors.New("name: letters, digits, '-' and '_' only, at most 32 characters")
	}
	if _, err := keys.ParsePublicKey(p.PublicKey); err != nil {
		return fmt.Errorf("public key: %w", err)
	}
	if p.Endpoint != "" {
		host, port, err := net.SplitHostPort(p.Endpoint)
		if n, perr := strconv.Atoi(port); err != nil || host == "" || perr != nil || n < 1 || n > 65535 {
			return fmt.Errorf("endpoint %q: use host:port, e.g. dc1.example.com:444", p.Endpoint)
		}
	}
	if p.Transport != "" && p.Transport != "udp" && p.Transport != "aead" && p.Transport != "tls" {
		return errors.New("transport must be udp, aead or tls")
	}
	if len(p.Subnets) == 0 && !p.Exit {
		return errors.New("a peer needs subnets or must be an internet exit")
	}
	for _, s := range p.Subnets {
		if s.Bits() == 0 {
			return errors.New("use the internet exit flag instead of 0.0.0.0/0")
		}
		for _, pool := range pools {
			if s.Overlaps(pool) {
				return fmt.Errorf("subnet %s overlaps the VPN pool %s", s, pool)
			}
		}
	}
	for _, o := range m.Peers() {
		if strings.EqualFold(o.Name, p.Name) {
			if o.Source == "env" {
				return errors.New("a peer with this name comes from the environment")
			}
			continue
		}
		if o.Interface() == p.Interface() {
			return fmt.Errorf("interface %s is already used by peer %s; choose a more distinct name", p.Interface(), o.Name)
		}
		if o.PublicKey == p.PublicKey {
			return fmt.Errorf("public key already used by peer %s", o.Name)
		}
		if o.Disabled || p.Disabled {
			continue
		}
		for _, a := range o.Subnets {
			for _, b := range p.Subnets {
				if a == b {
					return fmt.Errorf("subnet %s is already behind peer %s", a, o.Name)
				}
			}
		}
	}
	return nil
}

// Save stores an admin peer and applies it.
func (m *Manager) Save(p Peer) error {
	tp := &store.TunnelPeer{Name: p.Name, PublicKey: p.PublicKey, Endpoint: p.Endpoint, Transport: p.Transport, Exit: p.Exit,
		NAT: p.NAT, Disabled: p.Disabled, Keepalive: p.Keepalive}
	if p.PSK != "" {
		tp.PSK = m.Box.Seal([]byte(p.PSK), "tunnel-psk:"+strings.ToLower(p.Name))
	}
	for _, s := range p.Subnets {
		tp.Subnets = append(tp.Subnets, s.String())
	}
	if err := m.Store.SaveTunnelPeer(tp); err != nil {
		return err
	}
	m.Apply()
	return nil
}

// Delete removes an admin peer and applies the change.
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
	const kv = "tunnel/private_key"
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

// PublicKey returns this node's public key.
func (m *Manager) PublicKey() string {
	k, err := m.privateKey()
	if err != nil {
		return ""
	}
	return k.Public().String()
}

func (m *Manager) nodeConfig() (*gpconfig.NodeConfig, error) {
	k, err := m.privateKey()
	if err != nil {
		return nil, fmt.Errorf("tunnel key: %w", err)
	}
	transport := m.Cfg.Str("TUNNEL_TRANSPORT")
	if transport != "udp" && transport != "aead" && transport != "tls" {
		return nil, fmt.Errorf("TUNNEL_TRANSPORT must be udp, aead or tls")
	}
	if p, err := netip.ParsePrefix(m.Cfg.Str("TUNNEL_ADDRESS")); err != nil || !p.Addr().Is4() {
		return nil, fmt.Errorf("TUNNEL_ADDRESS must be an IPv4 CIDR")
	}
	name := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' {
			return r
		}
		return '-'
	}, strings.Split(m.Cfg.Str("VPN_HOSTNAME"), ".")[0])
	return &gpconfig.NodeConfig{
		PrivateKey:       k.String(),
		Name:             strings.ToUpper(name),
		DataDir:          m.Dir,
		InterfaceName:    m.Cfg.Str("TUNNEL_IFNAME"),
		Address:          m.Cfg.Str("TUNNEL_ADDRESS"),
		MTU:              m.Cfg.Int("TUNNEL_MTU"),
		FwMark:           0x676f,
		PushRoutes:       "false", // vpngw routes clients itself
		LogConns:         m.Cfg.Bool("TUNNEL_LOG_CONNECTIONS"),
		Listen:           m.Cfg.Str("TUNNEL_LISTEN"),
		Transport:        transport,
		TLS:              gpconfig.TLSServerConfig{Host: "www.microsoft.com"},
		FallbackMode:     "off",
		FallbackStatus:   403,
		ObfsMaxPad:       255,
		ObfsCover:        true,
		DefaultPSK:       m.Cfg.Str("TUNNEL_PSK"),
		DefaultInsecure:  m.Cfg.Bool("TUNNEL_TLS_INSECURE"),
		DefaultKeepalive: 25,
	}, nil
}

// goproxyPeers converts peers for the node.
func goproxyPeers(peers []Peer, insecure bool) []gpconfig.Peer {
	var out []gpconfig.Peer
	for _, p := range peers {
		gp := gpconfig.Peer{
			Name: p.Name, PublicKey: p.PublicKey, Endpoint: p.Endpoint, NAT: p.NAT, Disabled: p.Disabled,
			Interface: p.Interface(), Transport: p.Transport, PSK: p.PSK, KeepaliveSec: p.Keepalive,
			TLS: gpconfig.TLSClientConfig{Insecure: insecure},
		}
		for _, s := range p.Subnets {
			gp.Routes = append(gp.Routes, s.String())
		}
		if p.Exit {
			// Replies from the internet come back from any address.
			gp.Routes = append(gp.Routes, "0.0.0.0/0")
		}
		out = append(out, gp)
	}
	return out
}

// Enabled reports whether a node is needed.
func (m *Manager) Enabled() bool {
	return len(m.Peers()) > 0 || m.Cfg.Str("TUNNEL_LISTEN") != ""
}

// EnsureAddresses gives every peer interface the node's tunnel address.
// goproxy creates them without one, and the kernel's reverse-path filter
// (loose included) drops traffic arriving on an interface without an IPv4
// address unless the route back points into that very interface — which is
// never true for replies from the internet through an exit site.
func (m *Manager) EnsureAddresses() {
	pfx, err := netip.ParsePrefix(m.Cfg.Str("TUNNEL_ADDRESS"))
	if err != nil {
		return
	}
	addr := pfx.Addr().String() + "/32"
	for _, p := range m.Peers() {
		if p.Disabled {
			continue
		}
		ifc, err := net.InterfaceByName(p.Interface())
		if err != nil {
			continue
		}
		if hasIPv4(ifc) {
			continue
		}
		if out, err := exec.Command("ip", "-4", "addr", "add", addr, "dev", ifc.Name).CombinedOutput(); err != nil {
			slog.Warn("tunnel interface address", "dev", ifc.Name, "err", strings.TrimSpace(string(out)))
		}
	}
}

func hasIPv4(ifc *net.Interface) bool {
	addrs, _ := ifc.Addrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil {
			return true
		}
	}
	return false
}

func warnRPFilter() {
	b, err := os.ReadFile("/proc/sys/net/ipv4/conf/all/rp_filter")
	if err == nil && strings.TrimSpace(string(b)) == "1" {
		slog.Warn("net.ipv4.conf.all.rp_filter is 1 (strict): replies from internet exits through tunnels are dropped; set it to 2 (loose) on the host")
	}
}

// Run keeps the node running until ctx ends: it starts when peers exist,
// restarts after failures and on Restart.
func (m *Manager) Run(ctx context.Context) {
	m.mu.Lock()
	m.kick = make(chan struct{}, 1)
	m.mu.Unlock()
	log.SetFlags(0)
	log.SetOutput(goproxyLog{})
	warnRPFilter()
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				m.EnsureAddresses()
			}
		}
	}()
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
	if err := os.MkdirAll(m.Dir, 0o700); err != nil {
		return err
	}
	// The peer set comes from vpngw; never start with a stale file.
	_ = os.Remove(filepath.Join(m.Dir, "peers.json"))
	n, err := node.New(cfg)
	if err != nil {
		return err
	}
	if err := n.SetFilePeers(goproxyPeers(m.Peers(), cfg.DefaultInsecure)); err != nil {
		return fmt.Errorf("peers: %w", err)
	}
	stop := make(chan struct{})
	n.OnStarted = func() {
		m.mu.Lock()
		m.lastErr = ""
		m.started = time.Now()
		m.mu.Unlock()
		slog.Info("tunnel node started", "public_key", n.Info().PublicKey, "peers", len(m.Peers()))
		if m.OnChange != nil {
			go m.OnChange()
		}
	}
	m.mu.Lock()
	m.node, m.stop = n, stop
	m.mu.Unlock()
	errc := make(chan error, 1)
	go func() { errc <- n.Run(stop) }()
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

// Apply pushes the current peer set to the running node without dropping
// the sessions of unchanged peers.
func (m *Manager) Apply() {
	m.mu.Lock()
	n := m.node
	m.mu.Unlock()
	if n == nil {
		m.Restart() // starts the node if it was idle
		return
	}
	if !m.Enabled() {
		m.Restart()
		return
	}
	if err := n.SetFilePeers(goproxyPeers(m.Peers(), m.Cfg.Bool("TUNNEL_TLS_INSECURE"))); err != nil {
		slog.Error("apply tunnel peers", "err", err)
		m.setErr(err.Error())
	}
	if m.OnChange != nil {
		go m.OnChange()
	}
}

// PeerStatus is a peer with its live state.
type PeerStatus struct {
	Peer
	InterfaceUp bool
	Connected   bool
	Links       []node.LinkInfo
	RxBytes     uint64
	TxBytes     uint64
}

// Status describes the node.
type Status struct {
	Running   bool
	Error     string
	Since     time.Time
	PublicKey string
	Info      node.Info
	Peers     []PeerStatus
}

// Status returns the node and peer state.
func (m *Manager) Status() Status {
	m.mu.Lock()
	n := m.node
	st := Status{Running: n != nil, Error: m.lastErr, Since: m.started}
	m.mu.Unlock()
	st.PublicKey = m.PublicKey()
	live := map[string]node.PeerInfo{}
	if n != nil {
		st.Info = n.Info()
		for _, pi := range n.Peers() {
			live[pi.Name] = pi
		}
	}
	for _, p := range m.Peers() {
		ps := PeerStatus{Peer: p}
		if pi, ok := live[p.Name]; ok {
			ps.InterfaceUp = pi.InterfaceUp
			ps.Links = pi.Links
			ps.Connected = len(pi.Links) > 0
			for _, l := range pi.Links {
				ps.RxBytes += l.RxBytes
				ps.TxBytes += l.TxBytes
			}
		}
		st.Peers = append(st.Peers, ps)
	}
	return st
}

// RemoteConfig returns the goproxy environment for the remote site's node.
func (m *Manager) RemoteConfig(p Peer, publicEndpoint string) string {
	var b strings.Builder
	st := m.Status()
	name := strings.ToUpper(strings.NewReplacer("-", "_", ".", "_").Replace(strings.Split(m.Cfg.Str("VPN_HOSTNAME"), ".")[0]))
	if name == "" {
		name = "VPNGW"
	}
	fmt.Fprintf(&b, "# goproxy node of site %s: add this gateway as a peer\n", p.Name)
	fmt.Fprintf(&b, "GOPROXY_PEER_%s_PUBLIC_KEY=%s\n", name, st.PublicKey)
	addr, _ := netip.ParsePrefix(m.Cfg.Str("TUNNEL_ADDRESS"))
	if p.NAT {
		fmt.Fprintf(&b, "GOPROXY_PEER_%s_ROUTES=%s/32   # VPN clients arrive from this address (or hand out an _IP)\n", name, addr.Addr())
	} else {
		var pools []string
		for _, proto := range config.Protocols {
			pools = append(pools, m.Cfg.Pools()[proto].String())
		}
		fmt.Fprintf(&b, "GOPROXY_PEER_%s_ROUTES=%s %s/32   # VPN pools keep their addresses; route them to the node\n", name, strings.Join(pools, " "), addr.Addr())
	}
	if p.Endpoint == "" && publicEndpoint != "" {
		fmt.Fprintf(&b, "GOPROXY_PEER_%s_ENDPOINT=%s\n", name, publicEndpoint)
	}
	if p.Transport != "" {
		fmt.Fprintf(&b, "GOPROXY_PEER_%s_TRANSPORT=%s\n", name, p.Transport)
	}
	b.WriteString("GOPROXY_PEER_" + name + "_PSK=<the shared PSK>\n")
	if p.Exit {
		src := addr.Addr().String() + "/32"
		if !p.NAT {
			src = "the VPN pools"
		}
		fmt.Fprintf(&b, "# internet exit: NAT what arrives from this gateway (%s, or the IP you hand out), e.g.\n", src)
		b.WriteString("# GOPROXY_MASQUERADE=eth0 and GOPROXY_MASQUERADE_IPS=<its TUN network> " + src + "\n")
	}
	fmt.Fprintf(&b, "GOPROXY_MTU=%d   # not above the path MTU minus 52 bytes (udp); keep both sides equal\n", m.Cfg.Int("TUNNEL_MTU"))
	return b.String()
}

type goproxyLog struct{}

func (goproxyLog) Write(p []byte) (int, error) {
	msg := strings.TrimSpace(string(p))
	if msg != "" {
		slog.Info(msg, "proc", "tunnels")
	}
	return len(p), nil
}
