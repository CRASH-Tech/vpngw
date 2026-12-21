package mesh

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"vpngw/internal/mesh/keys"
	"vpngw/internal/mesh/noise"
)

// fakeDev is a TUN without the kernel: the test writes "host" packets into
// in and reads what the node delivered from out.
type fakeDev struct {
	name   string
	in     chan []byte
	out    chan []byte
	closed chan struct{}
	once   sync.Once
	mu     sync.Mutex
	mtu    int
}

func (d *fakeDev) Name() string { return d.name }
func (d *fakeDev) Read(b []byte) (int, error) {
	select {
	case p := <-d.in:
		return copy(b, p), nil
	case <-d.closed:
		return 0, os.ErrClosed
	}
}
func (d *fakeDev) Write(p []byte) (int, error) {
	select {
	case d.out <- append([]byte(nil), p...):
	default:
	}
	return len(p), nil
}
func (d *fakeDev) SetMTU(m int) error { d.mu.Lock(); d.mtu = m; d.mu.Unlock(); return nil }
func (d *fakeDev) getMTU() int        { d.mu.Lock(); defer d.mu.Unlock(); return d.mtu }
func (d *fakeDev) Close() error       { d.once.Do(func() { close(d.closed) }); return nil }

// devices hands out fake TUNs by name.
type devices struct {
	mu   sync.Mutex
	devs map[string]*fakeDev
}

func (ds *devices) open(name string, _ netip.Prefix, mtu int) (Device, error) {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	if ds.devs == nil {
		ds.devs = map[string]*fakeDev{}
	}
	d := &fakeDev{name: name, in: make(chan []byte, 16), out: make(chan []byte, 64), closed: make(chan struct{}), mtu: mtu}
	ds.devs[name] = d
	return d, nil
}

func (ds *devices) get(t *testing.T, name string) *fakeDev {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		ds.mu.Lock()
		d := ds.devs[name]
		ds.mu.Unlock()
		if d != nil {
			return d
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no device %s", name)
	return nil
}

type testNode struct {
	*Node
	key  keys.PrivateKey
	devs *devices
	stop chan struct{}
	done chan error
	logs *logBuf
}

type logBuf struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *logBuf) logf(f string, a ...any) {
	l.mu.Lock()
	fmt.Fprintf(&l.b, f+"\n", a...)
	l.mu.Unlock()
}

func (l *logBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

func freePort(t *testing.T, network string) string {
	t.Helper()
	if network == "udp" {
		c, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return c.LocalAddr().String()
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func fastConfig(name string, key keys.PrivateKey, addr string, ds *devices, logs *logBuf) Config {
	return Config{PrivateKey: key, Name: name, Address: netip.MustParsePrefix(addr), MTU: 1320,
		ProbeInterval: 50 * time.Millisecond, DeadAfter: 400 * time.Millisecond, HandshakeWait: 400 * time.Millisecond,
		FailbackEvery: 300 * time.Millisecond, RecordEvery: 300 * time.Millisecond, SummaryEvery: 200 * time.Millisecond,
		Logf: logs.logf, OpenDevice: ds.open, Cover: true}
}

func startNode(t *testing.T, cfg Config, peers []PeerConfig, ds *devices, logs *logBuf) *testNode {
	t.Helper()
	return startNodeWith(t, cfg, peers, ds, logs, nil)
}

// startNodeWith starts a node; setup, if set, sees it before it runs.
func startNodeWith(t *testing.T, cfg Config, peers []PeerConfig, ds *devices, logs *logBuf, setup func(*Node)) *testNode {
	t.Helper()
	n, err := New(cfg, peers)
	if err != nil {
		t.Fatal(err)
	}
	if setup != nil {
		setup(n)
	}
	tn := &testNode{Node: n, key: cfg.PrivateKey, devs: ds, stop: make(chan struct{}), done: make(chan error, 1), logs: logs}
	started := make(chan struct{})
	n.OnStarted = func() { close(started) }
	go func() { tn.done <- n.Run(tn.stop) }()
	select {
	case <-started:
	case err := <-tn.done:
		t.Fatalf("node %s: %v", cfg.Name, err)
	case <-time.After(3 * time.Second):
		t.Fatalf("node %s did not start", cfg.Name)
	}
	t.Cleanup(tn.halt)
	return tn
}

func (tn *testNode) halt() {
	select {
	case <-tn.stop:
	default:
		close(tn.stop)
		<-tn.done
	}
}

func genKey(t *testing.T) keys.PrivateKey {
	t.Helper()
	k, err := keys.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// ipv4 builds a UDP packet (ports 1000 → 2000) carrying payload; the
// nodes' NAT translates its source address and port, not the payload.
func ipv4(src, dst string, payload string) []byte {
	p := make([]byte, 28+len(payload))
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	p[8], p[9] = 64, 17
	s, d := netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4()
	copy(p[12:16], s[:])
	copy(p[16:20], d[:])
	binary.BigEndian.PutUint16(p[20:22], 1000)
	binary.BigEndian.PutUint16(p[22:24], 2000)
	binary.BigEndian.PutUint16(p[24:26], uint16(8+len(payload)))
	copy(p[28:], payload)
	return p
}

func waitFor(t *testing.T, what string, d time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func peerStatus(n *Node, name string) PeerStatus {
	for _, p := range n.Peers() {
		if p.Name == name {
			return p
		}
	}
	return PeerStatus{}
}

// expectPacket sends a packet into src's TUN and waits for it on dst's.
func expectPacket(t *testing.T, src, dst *fakeDev, payload string) {
	t.Helper()
	pkt := ipv4("10.1.0.1", "10.2.0.1", payload)
	deadline := time.After(3 * time.Second)
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	src.in <- pkt
	for {
		select {
		case got := <-dst.out:
			if bytes.Contains(got, []byte(payload)) {
				return
			}
		case <-tick.C:
			src.in <- pkt // the link may still be coming up
		case <-deadline:
			t.Fatalf("packet %q did not arrive; src %s dst %s", payload, src.name, dst.name)
		}
	}
}

// runNode starts a node with fake TUNs.
func runNode(t *testing.T, name, addr string, key keys.PrivateKey, listen []Endpoint, peers []PeerConfig, tweak func(*Config)) *testNode {
	t.Helper()
	ds, logs := &devices{}, &logBuf{}
	cfg := fastConfig(name, key, addr, ds, logs)
	cfg.Listen, cfg.TLSHost = listen, "node.example"
	if tweak != nil {
		tweak(&cfg)
	}
	return startNode(t, cfg, peers, ds, logs)
}

func network(tr string) string {
	if tr == UDP {
		return "udp"
	}
	return "tcp"
}

func TestLinkTransports(t *testing.T) {
	for _, tr := range []string{UDP, AEAD, TLS} {
		t.Run(tr, func(t *testing.T) {
			ka, kb := genKey(t), genKey(t)
			bAddr := freePort(t, network(tr))
			b := runNode(t, "B", "10.255.7.1/24", kb, []Endpoint{{tr, bAddr}},
				[]PeerConfig{{Name: "A", PublicKey: ka.Public(), PSK: DerivePSK("s"), Interface: "gp-a"}}, nil)
			a := runNode(t, "A", "10.255.250.1/32", ka, nil,
				[]PeerConfig{{Name: "B", PublicKey: kb.Public(), PSK: DerivePSK("s"), Interface: "gp-b", Endpoints: []Endpoint{{tr, bAddr}}, TLSInsecure: true}}, nil)
			expectPacket(t, a.devs.get(t, "gp-b"), b.devs.get(t, "gp-a"), "a to b")
			expectPacket(t, b.devs.get(t, "gp-a"), a.devs.get(t, "gp-b"), "b to a")
			waitFor(t, "probe answers", 3*time.Second, func() bool {
				st := peerStatus(a.Node, "B")
				return st.State == StateUp && st.RTT > 0 && len(st.Links) == 1 && st.Links[0].Probes
			})
			st := peerStatus(a.Node, "B")
			l := st.Links[0]
			if l.Direction != "out" || l.Version != ProtocolVersion || l.Transport != tr || !st.Endpoints[0].Current {
				t.Fatalf("link %+v endpoints %+v", l, st.Endpoints)
			}
			if bs := peerStatus(b.Node, "A"); bs.State != StateUp || bs.Links[0].Direction != "in" || !bs.Links[0].Probes {
				t.Fatalf("B's view: %+v", bs)
			}
			if tr == UDP {
				waitFor(t, "path MTU", 3*time.Second, func() bool { return peerStatus(a.Node, "B").Links[0].PathMTU == 1320 })
			}
		})
	}
}

// The first endpoint does not answer: the second is used, and the node moves
// back to the first once it comes up.
func TestEndpointFailoverAndBack(t *testing.T) {
	ka, kb := genKey(t), genKey(t)
	first, second := freePort(t, "udp"), freePort(t, "udp")
	bPeers := []PeerConfig{{Name: "A", PublicKey: ka.Public(), Interface: "gp-a"}}
	b := runNode(t, "B", "10.255.7.1/24", kb, []Endpoint{{UDP, second}}, bPeers, nil)
	a := runNode(t, "A", "10.255.250.1/32", ka, nil,
		[]PeerConfig{{Name: "B", PublicKey: kb.Public(), Interface: "gp-b", Endpoints: []Endpoint{{UDP, first}, {UDP, second}}}}, nil)
	waitFor(t, "link over the second endpoint", 3*time.Second, func() bool {
		st := peerStatus(a.Node, "B")
		return st.State == StateUp && len(st.Endpoints) == 2 && st.Endpoints[1].Current
	})
	st := peerStatus(a.Node, "B")
	if e := st.Endpoints[0].Error; e == nil || e.Kind != "refused" {
		t.Fatalf("first endpoint: %+v", e)
	}
	expectPacket(t, a.devs.get(t, "gp-b"), b.devs.get(t, "gp-a"), "via second")

	// The same site comes up on the first endpoint too.
	b2 := runNode(t, "B", "10.255.7.1/24", kb, []Endpoint{{UDP, first}}, bPeers, nil)
	waitFor(t, "move back to the first endpoint", 3*time.Second, func() bool {
		st := peerStatus(a.Node, "B")
		return st.State == StateUp && st.Endpoints[0].Current && st.Endpoints[0].Error == nil
	})
	expectPacket(t, a.devs.get(t, "gp-b"), b2.devs.get(t, "gp-a"), "via first")
	if !strings.Contains(a.logs.String(), "moved back to udp://"+first) {
		t.Fatalf("no failback in the log:\n%s", a.logs)
	}
	if st := peerStatus(a.Node, "B"); st.Reconnects != 0 {
		t.Fatalf("moving back is no reconnect: %d", st.Reconnects)
	}
}

// A site that goes away is noticed at once when the host says so (ICMP).
func TestStoppedSite(t *testing.T) {
	ka, kb := genKey(t), genKey(t)
	bAddr := freePort(t, "udp")
	b := runNode(t, "B", "10.255.7.1/24", kb, []Endpoint{{UDP, bAddr}}, []PeerConfig{{Name: "A", PublicKey: ka.Public(), Interface: "gp-a"}}, nil)
	a := runNode(t, "A", "10.255.250.1/32", ka, nil,
		[]PeerConfig{{Name: "B", PublicKey: kb.Public(), Interface: "gp-b", Endpoints: []Endpoint{{UDP, bAddr}}}}, nil)
	waitFor(t, "link up", 3*time.Second, func() bool { return peerStatus(a.Node, "B").State == StateUp })
	b.halt()
	waitFor(t, "link down", time.Second, func() bool { return peerStatus(a.Node, "B").State == StateDown })
	st := peerStatus(a.Node, "B")
	if st.LastError == nil || st.LastError.Kind != "refused" || st.Reconnects != 1 || st.DownSince.IsZero() {
		t.Fatalf("status %+v err %+v", st, st.LastError)
	}
}

// fakeSite answers handshakes over UDP like a node announcing version ver,
// with key k, and otherwise stays silent: no probe answers, no traffic.
func fakeSite(t *testing.T, k keys.PrivateKey, ver int) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	hello := `{"mtu":1320}`
	if ver > 1 {
		hello = fmt.Sprintf(`{"mtu":1320,"v":%d}`, ver)
	}
	go func() {
		buf := make([]byte, 65535)
		var ps *noise.PacketSession
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if ps != nil {
				if _, _, err := ps.Open(buf[:n]); err == nil {
					continue // read and ignore
				}
			}
			write := func(b []byte) error { _, err := pc.WriteTo(b, addr); return err }
			auth := func(keys.PublicKey, []byte) ([32]byte, []byte, bool) { return [32]byte{}, []byte(hello), true }
			if s, _, _, err := noise.RespondPacket(append([]byte(nil), buf[:n]...), k, auth, write); err == nil {
				ps = s
			}
		}
	}()
	return pc.LocalAddr().String()
}

// A site that stops answering probes is dropped within DeadAfter and
// dialled again.
func TestSilentSiteDropped(t *testing.T) {
	ka, kb := genKey(t), genKey(t)
	addr := fakeSite(t, kb, ProtocolVersion)
	a := runNode(t, "A", "10.255.250.1/32", ka, nil,
		[]PeerConfig{{Name: "B", PublicKey: kb.Public(), Interface: "gp-b", Endpoints: []Endpoint{{UDP, addr}}}}, nil)
	waitFor(t, "link up", 3*time.Second, func() bool { return len(peerStatus(a.Node, "B").Links) == 1 })
	waitFor(t, "dropped for silence", 3*time.Second, func() bool {
		st := peerStatus(a.Node, "B")
		return st.Reconnects >= 1 && st.LastError != nil && st.LastError.Kind == "dead"
	})
	if !strings.Contains(a.logs.String(), "no answer to probes") {
		t.Fatalf("log:\n%s", a.logs)
	}
}

func TestRefusedHandshakes(t *testing.T) {
	ka, kb, kOther := genKey(t), genKey(t), genKey(t)
	cases := []struct {
		name     string
		tr       string
		bPeers   []PeerConfig
		aPeerKey keys.PublicKey
		aPSK     string
		aKind    string // A's reason
		bReject  string // in B's refusals; "" = none
		bKey     bool   // the refusal names A's key
	}{
		{"unknown key", UDP, nil, kb.Public(), "", "noanswer", "unknown key", true},
		{"unknown key over aead", AEAD, nil, kb.Public(), "", "rejected", "unknown key", true},
		{"wrong key for the site", UDP, []PeerConfig{{Name: "A", PublicKey: ka.Public(), Interface: "gp-a"}}, kOther.Public(), "", "noanswer", "not for this node's key", false},
		{"psk mismatch", UDP, []PeerConfig{{Name: "A", PublicKey: ka.Public(), Interface: "gp-a", PSK: DerivePSK("one")}}, kb.Public(), "two", "psk", "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			bAddr := freePort(t, network(c.tr))
			b := runNode(t, "B", "10.255.7.1/24", kb, []Endpoint{{c.tr, bAddr}}, c.bPeers, nil)
			a := runNode(t, "A", "10.255.250.1/32", ka, nil, []PeerConfig{{Name: "B", PublicKey: c.aPeerKey, PSK: DerivePSK(c.aPSK),
				Interface: "gp-b", Endpoints: []Endpoint{{c.tr, bAddr}}}}, nil)
			waitFor(t, "a reason", 3*time.Second, func() bool {
				st := peerStatus(a.Node, "B")
				return st.LastError != nil && st.LastError.Kind == c.aKind
			})
			if st := peerStatus(a.Node, "B"); st.State != StateDown || st.Endpoints[0].Error == nil {
				t.Fatalf("status %+v", st)
			}
			rej := b.Rejects()
			if c.bReject == "" {
				if len(rej) != 0 {
					t.Fatalf("unexpected refusals %+v", rej)
				}
				return
			}
			if len(rej) != 1 || !strings.Contains(rej[0].Reason, c.bReject) || rej[0].From != "127.0.0.1" || rej[0].Transport != c.tr {
				t.Fatalf("refusals %+v", rej)
			}
			if c.bKey != (rej[0].Key == ka.Public().String()) {
				t.Fatalf("key in refusal: %q", rej[0].Key)
			}
		})
	}
}

// Nodes of older protocol versions are refused with a reason.
func TestOldVersionsRefused(t *testing.T) {
	for _, v := range []int{1, 2} {
		ka, kb := genKey(t), genKey(t)
		addr := fakeSite(t, kb, v)
		a := runNode(t, "A", "10.255.250.1/32", ka, nil,
			[]PeerConfig{{Name: "B", PublicKey: kb.Public(), Interface: "gp-b", Endpoints: []Endpoint{{UDP, addr}}}}, nil)
		waitFor(t, "version reason", 3*time.Second, func() bool {
			st := peerStatus(a.Node, "B")
			return st.LastError != nil && st.LastError.Kind == "version" && strings.Contains(st.LastError.Text, fmt.Sprintf("protocol %d", v))
		})
		a.halt()
	}
}

// The link MTU is the smaller of both sides; the site's TUN gets it.
func TestMTUNegotiated(t *testing.T) {
	ka, kb := genKey(t), genKey(t)
	bAddr := freePort(t, "tcp")
	runNode(t, "B", "10.255.7.1/24", kb, []Endpoint{{AEAD, bAddr}}, []PeerConfig{{Name: "A", PublicKey: ka.Public(), Interface: "gp-a"}},
		func(c *Config) { c.MTU = 1200 })
	a := runNode(t, "A", "10.255.250.1/32", ka, nil,
		[]PeerConfig{{Name: "B", PublicKey: kb.Public(), Interface: "gp-b", Endpoints: []Endpoint{{AEAD, bAddr}}}}, nil)
	waitFor(t, "link up, sized", 3*time.Second, func() bool {
		st := peerStatus(a.Node, "B")
		return st.State == StateUp && st.MTU == 1200
	})
	if st := peerStatus(a.Node, "B"); st.Links[0].MTU != 1200 || st.MTU != 1200 || a.devs.get(t, "gp-b").getMTU() != 1200 {
		t.Fatalf("mtu: link %d status %d device %d", st.Links[0].MTU, st.MTU, a.devs.get(t, "gp-b").getMTU())
	}
}

// Changing what sessions do not depend on keeps them; changing the PSK does not.
func TestSetPeersKeepsSessions(t *testing.T) {
	ka, kb := genKey(t), genKey(t)
	bAddr := freePort(t, "udp")
	runNode(t, "B", "10.255.7.1/24", kb, []Endpoint{{UDP, bAddr}}, []PeerConfig{{Name: "A", PublicKey: ka.Public(), Interface: "gp-a"}}, nil)
	pc := PeerConfig{Name: "B", PublicKey: kb.Public(), Interface: "gp-b", Endpoints: []Endpoint{{UDP, bAddr}}}
	a := runNode(t, "A", "10.255.250.1/32", ka, nil, []PeerConfig{pc}, nil)
	waitFor(t, "link up", 3*time.Second, func() bool { return peerStatus(a.Node, "B").State == StateUp })
	since := peerStatus(a.Node, "B").Links[0].Since
	pc.Interval = 7 * time.Second
	if err := a.SetPeers([]PeerConfig{pc}); err != nil {
		t.Fatal(err)
	}
	if st := peerStatus(a.Node, "B"); st.State != StateUp || !st.Links[0].Since.Equal(since) {
		t.Fatalf("interval change dropped the session: %+v", st)
	}
	pc.PSK = DerivePSK("new")
	if err := a.SetPeers([]PeerConfig{pc}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "a PSK reason", 3*time.Second, func() bool {
		st := peerStatus(a.Node, "B")
		return st.LastError != nil && st.LastError.Kind == "psk"
	})
	if err := a.SetPeers([]PeerConfig{pc, pc}); err == nil {
		t.Fatal("duplicate sites accepted")
	}
}

func TestClassify(t *testing.T) {
	udp, tcp := Endpoint{UDP, "h:1"}, Endpoint{AEAD, "h:1"}
	for _, c := range []struct {
		err  error
		ep   Endpoint
		kind string
	}{
		{&net.DNSError{Err: "no such host", Name: "h"}, udp, "dns"},
		{handshakeError{noise.ErrPSKMismatch}, udp, "psk"},
		{handshakeError{os.ErrDeadlineExceeded}, udp, "noanswer"},
		{os.ErrDeadlineExceeded, tcp, "timeout"},
		{errors.New("strange"), udp, "error"},
	} {
		if r := classify(c.err, c.ep); r.Kind != c.kind || r.Text == "" {
			t.Errorf("%v: %+v, want %s", c.err, r, c.kind)
		}
	}
}

// A listen port that is taken stops a node, unless the listen address is
// the default one (ListenSoft): then the node runs without that listener,
// says why, and keeps the others.
func TestListenSoft(t *testing.T) {
	busy, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	taken := Endpoint{UDP, busy.LocalAddr().String()}
	free := Endpoint{UDP, freePort(t, "udp")}

	ds, logs := &devices{}, &logBuf{}
	cfg := fastConfig("H", genKey(t), "10.255.7.1/32", ds, logs)
	cfg.Listen = []Endpoint{taken}
	n, err := New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := n.Run(make(chan struct{})); err == nil || !strings.Contains(err.Error(), "listen") {
		t.Fatalf("a taken port did not stop the node: %v", err)
	}

	tn := runNode(t, "S", "10.255.7.2/32", genKey(t), []Endpoint{taken, free}, nil, func(c *Config) { c.ListenSoft = true })
	info := tn.Info()
	if len(info.Listen) != 1 || info.Listen[0] != free {
		t.Fatalf("listening on %v, want only %v", info.Listen, free)
	}
	if len(info.ListenFailed) != 1 || !strings.Contains(info.ListenFailed[0], taken.String()) {
		t.Fatalf("failed listeners %v", info.ListenFailed)
	}
}
