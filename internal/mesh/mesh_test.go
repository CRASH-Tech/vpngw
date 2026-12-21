package mesh

import (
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
