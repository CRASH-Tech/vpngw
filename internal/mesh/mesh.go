// Package mesh links this gateway with other sites. Every site (peer) gets a
// TUN of its own: what the host routes into it goes to the site through an
// encrypted, obfuscated session (Noise IKpsk2 over udp, aead or tls), and what
// the site sends comes out of it.
//
// Inside each session the two nodes exchange control messages. Probes every
// second measure round-trip time and loss and find the path MTU; a link that
// stops answering is dropped and dialled again, through the next endpoint
// when the site has several. Nodes of protocol version 1 (before control
// messages) skip them as cover traffic: links to them work without probes.
package mesh

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/blake2s"

	"vpngw/internal/mesh/keys"
	"vpngw/internal/mesh/tun"
)

// ProtocolVersion is announced in the handshake. 2: control messages
// (probes). Nodes that announce nothing are version 1.
const ProtocolVersion = 2

// Transports.
const (
	UDP  = "udp"  // datagrams, no head-of-line blocking
	AEAD = "aead" // raw TCP carrying a random-looking record stream
	TLS  = "tls"  // a genuine TLS connection
)

// ValidTransport reports whether t names a transport.
func ValidTransport(t string) bool { return t == UDP || t == AEAD || t == TLS }

// Endpoint is an address with the transport spoken there: where we connect
// to a site, or where we listen.
type Endpoint struct {
	Transport string
	Addr      string // host:port
}

// String is the endpoint as written in settings: transport://host:port.
func (e Endpoint) String() string { return e.Transport + "://" + e.Addr }

// ParseEndpoints parses a list such as "vpn.example.com:444,
// tls://vpn2.example.com:8444" (commas or spaces between entries). Entries
// without a transport get def.
func ParseEndpoints(s, def string) ([]Endpoint, error) {
	var out []Endpoint
	seen := map[Endpoint]bool{}
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' }) {
		e := Endpoint{Transport: def, Addr: f}
		if tr, addr, ok := strings.Cut(f, "://"); ok {
			e = Endpoint{Transport: strings.ToLower(tr), Addr: addr}
		}
		if !ValidTransport(e.Transport) {
			return nil, fmt.Errorf("%s: transport must be udp, aead or tls", f)
		}
		host, port, err := net.SplitHostPort(e.Addr)
		if err != nil {
			return nil, fmt.Errorf("%s: need host:port", f)
		}
		if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("%s: bad port", f)
		}
		if host == "" {
			e.Addr = net.JoinHostPort("0.0.0.0", port)
		}
		if seen[e] {
			return nil, fmt.Errorf("%s: listed twice", f)
		}
		seen[e] = true
		out = append(out, e)
	}
	return out, nil
}

// Device is a site's TUN as the node uses it (a fake one in tests).
type Device interface {
	Name() string
	Read(buf []byte) (int, error)
	Write(pkt []byte) (int, error)
	SetMTU(mtu int) error
	Close() error
}

// OpenTUN creates the TUN name, gives it addr and mtu and brings it up.
func OpenTUN(name string, addr netip.Prefix, mtu int) (Device, error) {
	dev, err := tun.Open(name)
	if err != nil {
		return nil, err
	}
	cidr := ""
	if addr.IsValid() {
		cidr = addr.String()
	}
	if err := dev.Configure(cidr, mtu); err != nil {
		dev.Close()
		return nil, err
	}
	return dev, nil
}

// Config describes this node.
type Config struct {
	PrivateKey keys.PrivateKey
	Name       string // told to the sites in the handshake
	// Address is this node's tunnel address; every site's TUN gets it (as
	// /32), and its network is told to the sites that connect here.
	Address netip.Prefix
	MTU     int
	FwMark  int        // SO_MARK of the tunnels' own sockets
	Listen  []Endpoint // where sites may connect; empty = we only connect out
	TLSHost string     // name in the self-signed certificate of tls listeners

	MaxPad   int           // random padding per record (0 = noise default)
	Cover    bool          // random cover traffic instead of fixed keepalives
	Interval time.Duration // between cover records or keepalives (0 = 25s)

	ProbeInterval time.Duration // between probes (0 = 1s)
	DeadAfter     time.Duration // a link without probe answers this long is dropped (0 = 5s)
	HandshakeWait time.Duration // how long a handshake may take (0 = 5s)
	FailbackEvery time.Duration // how often a link on a later endpoint tries the earlier ones (0 = 30s)

	LogConns bool                          // log every connection through the tunnels
	Logf     func(format string, a ...any) // nil = discard

	// OpenDevice creates a site's TUN; nil = OpenTUN.
	OpenDevice func(name string, addr netip.Prefix, mtu int) (Device, error)
}

func (c *Config) setDefaults() {
	if c.ProbeInterval <= 0 {
		c.ProbeInterval = time.Second
	}
	if c.DeadAfter <= 0 {
		c.DeadAfter = 5 * time.Second
	}
	if c.HandshakeWait <= 0 {
		c.HandshakeWait = 5 * time.Second
	}
	if c.FailbackEvery <= 0 {
		c.FailbackEvery = 30 * time.Second
	}
	if c.Interval <= 0 {
		c.Interval = 25 * time.Second
	}
	if c.Logf == nil {
		c.Logf = func(string, ...any) {}
	}
	if c.OpenDevice == nil {
		c.OpenDevice = OpenTUN
	}
}

func (c *Config) validate() error {
	if !c.Address.IsValid() || !c.Address.Addr().Is4() {
		return errors.New("tunnel address must be an IPv4 prefix")
	}
	if c.MTU < 576 || c.MTU > 65535 {
		return fmt.Errorf("MTU %d out of range (576-65535)", c.MTU)
	}
	for _, l := range c.Listen {
		if !ValidTransport(l.Transport) {
			return fmt.Errorf("listen %s: unknown transport", l)
		}
	}
	return nil
}

// PeerConfig is a site.
type PeerConfig struct {
	Name      string
	PublicKey keys.PublicKey
	PSK       [32]byte   // see DerivePSK
	Endpoints []Endpoint // tried in order; empty = the site connects to us
	Interface string     // its TUN
	// IP is the tunnel address handed to the site when it connects to us
	// (invalid = none): its traffic arrives from that address.
	IP          netip.Addr
	NAT         bool          // clients' traffic reaches the site from our tunnel address
	Interval    time.Duration // cover/keepalive interval (0 = node default)
	TLSInsecure bool          // accept self-signed certificates of tls endpoints
	SNI         string        // server name for tls endpoints (empty = the host)
}

// sessionEqual reports whether two configurations of a site can share its
// sessions: identity, PSK and handed-out address are part of the handshake,
// endpoints and TLS settings of the dialing, the interface lives as long as
// the peer.
func sessionEqual(a, b *PeerConfig) bool {
	if len(a.Endpoints) != len(b.Endpoints) {
		return false
	}
	for i := range a.Endpoints {
		if a.Endpoints[i] != b.Endpoints[i] {
			return false
		}
	}
	return a.Name == b.Name && a.PublicKey == b.PublicKey && a.PSK == b.PSK && a.IP == b.IP &&
		a.Interface == b.Interface && a.TLSInsecure == b.TLSInsecure && a.SNI == b.SNI
}

// DerivePSK turns the configured PSK string into a 32-byte key. Empty yields an
// all-zero PSK (still a valid IKpsk2 key). A 32-byte base64 value is used as-is;
// anything else is a passphrase hashed with BLAKE2s. The prefix stays
// "goproxy-psk:" so sites set up before the mesh keep their PSKs.
func DerivePSK(s string) [32]byte {
	var out [32]byte
	if s == "" {
		return out
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil && len(b) == 32 {
		copy(out[:], b)
		return out
	}
	return blake2s.Sum256([]byte("goproxy-psk:" + s))
}

// ValidPeerName reports whether name can name a site: letters, digits, '-'
// and '_', at most 32 characters.
func ValidPeerName(name string) bool {
	if name == "" || len(name) > 32 {
		return false
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

// ValidInterfaceName reports whether name can name a network interface
// (Linux: up to 15 characters; restricted here to a safe set).
func ValidInterfaceName(name string) bool {
	if name == "" || len(name) > 15 || name == "." || name == ".." {
		return false
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.') {
			return false
		}
	}
	return true
}

// validatePeers checks a set of sites: names, keys and interfaces are unique.
func validatePeers(peers []PeerConfig) error {
	names := map[string]bool{}
	keyOwner := map[keys.PublicKey]string{}
	ifOwner := map[string]string{}
	for i := range peers {
		p := &peers[i]
		if !ValidPeerName(p.Name) {
			return fmt.Errorf("site name %q: use letters, digits, '-' and '_' (up to 32)", p.Name)
		}
		if names[p.Name] {
			return fmt.Errorf("site %q is defined twice", p.Name)
		}
		names[p.Name] = true
		if other, ok := keyOwner[p.PublicKey]; ok {
			return fmt.Errorf("sites %q and %q have the same public key", other, p.Name)
		}
		keyOwner[p.PublicKey] = p.Name
		if !ValidInterfaceName(p.Interface) {
			return fmt.Errorf("site %q: interface %q: use letters, digits, '-', '_' and '.' (up to 15)", p.Name, p.Interface)
		}
		if other, ok := ifOwner[p.Interface]; ok {
			return fmt.Errorf("sites %q and %q have the same interface %q", other, p.Name, p.Interface)
		}
		ifOwner[p.Interface] = p.Name
		for _, e := range p.Endpoints {
			if !ValidTransport(e.Transport) {
				return fmt.Errorf("site %q: endpoint %s: unknown transport", p.Name, e)
			}
		}
	}
	return nil
}
