package mesh

import (
	"bytes"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"vpngw/internal/mesh/keys"
)

func nodeStatus(n *Node, name string) NodeStatus {
	for _, s := range n.Nodes() {
		if s.Name == name {
			return s
		}
	}
	return NodeStatus{}
}

// meshNode is a node of a test mesh.
type meshNode struct {
	name string
	key  keys.PrivateKey
	addr string // overlay address
	ep   Endpoint
	*testNode
}

// neighbour is how n is configured on a node linked with it.
func (m *meshNode) neighbour(dial bool) PeerConfig {
	pc := PeerConfig{Name: m.name, PublicKey: m.key.Public()}
	if dial {
		pc.Endpoints = []Endpoint{m.ep}
	}
	return pc
}

func newMeshNode(t *testing.T, name, addr string) *meshNode {
	return &meshNode{name: name, key: genKey(t), addr: addr, ep: Endpoint{UDP, freePort(t, "udp")}}
}

func (m *meshNode) start(t *testing.T, peers []PeerConfig, exports ...string) {
	t.Helper()
	m.testNode = runNode(t, m.name, m.addr+"/32", m.key, []Endpoint{m.ep}, peers, func(c *Config) {
		for _, e := range exports {
			c.Exports = append(c.Exports, netip.MustParsePrefix(e))
		}
	})
}

// A — B — C: A reaches C and its network through B, both ways, and A's
// record reaches C. Then a direct link A–C is used instead, and when it
// goes, B again.
func TestTransitAndReroute(t *testing.T) {
	a, b, c := newMeshNode(t, "A", "10.255.0.1"), newMeshNode(t, "B", "10.255.0.2"), newMeshNode(t, "C", "10.255.0.3")
	b.start(t, []PeerConfig{a.neighbour(false), c.neighbour(false)})
	c.start(t, []PeerConfig{b.neighbour(true)}, "10.3.0.0/24", "0.0.0.0/0")
	var changes atomic.Int32
	a.start(t, []PeerConfig{b.neighbour(true)})
	a.OnChange = func() { changes.Add(1) }

	waitFor(t, "C reachable from A via B", 5*time.Second, func() bool {
		s := nodeStatus(a.Node, "C")
		return s.Reachable && s.Hops == 2 && s.Via == "B"
	})
	sc := nodeStatus(a.Node, "C")
	if !sc.Exit || !slices.Contains(sc.Exports, netip.MustParsePrefix("10.3.0.0/24")) || sc.Addr.String() != "10.255.0.3" ||
		sc.Iface != "gp-c" || sc.Neighbor || sc.MTU != 1320-10 || !slices.Equal(sc.Path, []string{"B", "C"}) {
		t.Fatalf("A's view of C: %+v", sc)
	}
	waitFor(t, "A known at C", 5*time.Second, func() bool { return nodeStatus(c.Node, "A").Reachable })
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("A:\n%s\nB:\n%s\nC:\n%s", a.logs, b.logs, c.logs)
		}
	})
	// A's TUN for C carries packets to C's TUN for A, and back.
	expectPacket(t, a.devs.get(t, "gp-c"), c.devs.get(t, "gp-a"), "a to c through b")
	expectPacket(t, c.devs.get(t, "gp-a"), a.devs.get(t, "gp-c"), "c to a through b")
	if b.Info().Transit == 0 {
		t.Fatal("B passed nothing on")
	}
	if changes.Load() == 0 {
		t.Fatal("A's owner was not told about C")
	}

	// A direct link A–C appears: it is cheaper.
	if err := a.SetPeers([]PeerConfig{b.neighbour(true), c.neighbour(true)}); err != nil {
		t.Fatal(err)
	}
	if err := c.SetPeers([]PeerConfig{b.neighbour(true), a.neighbour(false)}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "direct path to C", 5*time.Second, func() bool {
		s := nodeStatus(a.Node, "C")
		return s.Reachable && s.Hops == 1 && s.Via == "C" && slices.Equal(s.Path, []string{"C"})
	})
	expectPacket(t, a.devs.get(t, "gp-c"), c.devs.get(t, "gp-a"), "a to c direct")
	transit := b.Info().Transit

	// The direct link goes: through B again.
	if err := a.SetPeers([]PeerConfig{b.neighbour(true)}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "path via B again", 5*time.Second, func() bool {
		s := nodeStatus(a.Node, "C")
		return s.Reachable && s.Hops == 2 && s.Via == "B"
	})
	expectPacket(t, a.devs.get(t, "gp-c"), c.devs.get(t, "gp-a"), "a to c through b again")
	if b.Info().Transit <= transit {
		t.Fatal("B passed nothing on after the reroute")
	}
}

// When B goes away, C becomes unreachable for A (no other path) and its
// packets are dropped, not sent elsewhere; C's record stays (its networks
// keep their interface, so routes stay closed).
func TestUnreachableNode(t *testing.T) {
	a, b, c := newMeshNode(t, "A", "10.255.0.1"), newMeshNode(t, "B", "10.255.0.2"), newMeshNode(t, "C", "10.255.0.3")
	b.start(t, []PeerConfig{a.neighbour(false), c.neighbour(false)})
	c.start(t, []PeerConfig{b.neighbour(true)}, "10.3.0.0/24")
	a.start(t, []PeerConfig{b.neighbour(true)})
	waitFor(t, "C reachable", 5*time.Second, func() bool { return nodeStatus(a.Node, "C").Reachable })
	b.halt()
	waitFor(t, "C unreachable", 3*time.Second, func() bool {
		s := nodeStatus(a.Node, "C")
		return s.Name == "C" && !s.Reachable && len(s.Exports) == 1
	})
	if d := a.devs.get(t, "gp-c"); d == nil {
		t.Fatal("C's interface went away")
	}
}

// Exports change at runtime: the new record reaches the others.
func TestSetExports(t *testing.T) {
	a, b := newMeshNode(t, "A", "10.255.0.1"), newMeshNode(t, "B", "10.255.0.2")
	b.start(t, []PeerConfig{a.neighbour(false)})
	a.start(t, []PeerConfig{b.neighbour(true)})
	waitFor(t, "B knows A", 5*time.Second, func() bool { return nodeStatus(b.Node, "A").Addr.IsValid() })
	a.SetExports([]netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")}, []string{"C"})
	waitFor(t, "B sees A's exports", 3*time.Second, func() bool {
		s := nodeStatus(b.Node, "A")
		return len(s.Exports) == 1 && !s.AllowsUs // only C may use them
	})
	a.SetExports([]netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")}, nil)
	waitFor(t, "B allowed", 3*time.Second, func() bool { return nodeStatus(b.Node, "A").AllowsUs })
}

// What a node tells about itself (country, uplink) reaches the others.
func TestSetAbout(t *testing.T) {
	a, b := newMeshNode(t, "A", "10.255.0.1"), newMeshNode(t, "B", "10.255.0.2")
	b.start(t, []PeerConfig{a.neighbour(false)})
	a.start(t, []PeerConfig{b.neighbour(true)})
	waitFor(t, "B knows A", 5*time.Second, func() bool { return nodeStatus(b.Node, "A").Addr.IsValid() })
	if ab := nodeStatus(b.Node, "A").About; ab != (About{}) {
		t.Fatalf("A tells %+v", ab)
	}
	want := About{Country: "LV", Bandwidth: Bandwidth{Down: 1e9, Up: 2e8}}
	a.SetAbout(want)
	waitFor(t, "B sees A's country and uplink", 3*time.Second, func() bool { return nodeStatus(b.Node, "A").About == want })
	if own := nodeStatus(a.Node, "A").About; own != want {
		t.Fatalf("A's own: %+v", own)
	}
	a.SetAbout(About{})
	waitFor(t, "B sees nothing", 3*time.Second, func() bool { return nodeStatus(b.Node, "A").About == About{} })
	// B's record tells where B sees A from.
	waitFor(t, "where B sees A from", 3*time.Second, func() bool {
		for _, l := range nodeStatus(a.Node, "B").Links {
			if l.Name == "A" && l.Seen == "127.0.0.1" {
				return true
			}
		}
		return false
	})
}

// awaitPacket sends pkt into src's TUN until a packet carrying payload comes
// out of dst's, and returns it.
func awaitPacket(t *testing.T, src, dst *fakeDev, pkt []byte, payload string) []byte {
	t.Helper()
	deadline := time.After(3 * time.Second)
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	src.in <- pkt
	for {
		select {
		case got := <-dst.out:
			if bytes.Contains(got, []byte(payload)) {
				return got
			}
		case <-tick.C:
			src.in <- pkt
		case <-deadline:
			t.Fatalf("packet %q did not arrive", payload)
		}
	}
}

// A source B lists in its routed sources reaches B with its own address,
// and B's replies reach it untouched; other sources leave with A's overlay
// address. B's sources reach A in its record.
func TestRoutedSources(t *testing.T) {
	a, b := newMeshNode(t, "A", "10.255.0.1"), newMeshNode(t, "B", "10.255.0.2")
	b.start(t, []PeerConfig{a.neighbour(false)}, "10.2.0.0/24")
	a.start(t, []PeerConfig{b.neighbour(true)})
	src := Sources{Pools: []netip.Prefix{netip.MustParsePrefix("10.250.0.0/18")}, Transit: []netip.Prefix{netip.MustParsePrefix("10.21.0.0/24")},
		Routed: []netip.Prefix{netip.MustParsePrefix("10.241.0.0/16")}}
	b.SetSources(src)
	waitFor(t, "A sees B's sources", 5*time.Second, func() bool {
		s := nodeStatus(a.Node, "B")
		return len(s.Sources.Routed) == 1 && len(s.Sources.Pools) == 1 && len(s.Sources.Transit) == 1
	})
	ab, ba := a.devs.get(t, "gp-b"), b.devs.get(t, "gp-a")

	got := awaitPacket(t, ab, ba, ipv4("10.241.0.5", "10.2.0.10", "routed"), "routed")
	if s := netip.AddrFrom4([4]byte(got[12:16])); s.String() != "10.241.0.5" {
		t.Fatalf("routed source arrived as %s", s)
	}
	got = awaitPacket(t, ba, ab, ipv4("10.2.0.10", "10.241.0.5", "reply"), "reply")
	if d := netip.AddrFrom4([4]byte(got[16:20])); d.String() != "10.241.0.5" {
		t.Fatalf("reply to a routed source arrived for %s", d)
	}
	got = awaitPacket(t, ab, ba, ipv4("10.250.0.5", "10.2.0.10", "natted"), "natted")
	if s := netip.AddrFrom4([4]byte(got[12:16])); s.String() != "10.255.0.1" {
		t.Fatalf("other source arrived as %s", s)
	}
	back := ipv4("10.2.0.10", "10.255.0.1", "back")
	copy(back[20:22], got[22:24]) // from the port it was sent to
	copy(back[22:24], got[20:22]) // to the translated port
	got = awaitPacket(t, ba, ab, back, "back")
	if d := netip.AddrFrom4([4]byte(got[16:20])); d.String() != "10.250.0.5" {
		t.Fatalf("reply to a translated source arrived for %s", d)
	}
	if own := nodeStatus(b.Node, "B").Sources; len(own.Routed) != 1 {
		t.Fatalf("B's own sources: %+v", own)
	}
}
