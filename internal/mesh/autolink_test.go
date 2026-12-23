package mesh

import (
	"testing"
	"time"

	"vpngw/internal/mesh/keys"
)

func TestLinkPSKSymmetric(t *testing.T) {
	a, b, c := genKey(t), genKey(t), genKey(t)
	ab, err := LinkPSK(a, b.Public())
	if err != nil {
		t.Fatal(err)
	}
	ba, _ := LinkPSK(b, a.Public())
	ac, _ := LinkPSK(a, c.Public())
	if ab != ba {
		t.Fatal("the two ends derive different PSKs")
	}
	if ab == ac || ab == ([32]byte{}) {
		t.Fatal("the PSK does not depend on the pair")
	}
}

// A, B and C joined the mesh through H only (a star). Each learns the
// others from their records (automatic links, endpoints) and links with
// them by itself with the derived PSK, as the owner does (tunnels'
// autolink.go). A cannot reach C directly (C's address does not answer
// for A, and C has none for A): A reaches C through the mesh. Then H goes
// away: nothing depended on it. A still reaches B directly and C through
// B.
func TestStarBecomesMesh(t *testing.T) {
	h := newMeshNode(t, "H", "10.255.0.10")
	a, b, c := newMeshNode(t, "A", "10.255.0.1"), newMeshNode(t, "B", "10.255.0.2"), newMeshNode(t, "C", "10.255.0.3")
	all := []*meshNode{a, b, c}
	start := func(m *meshNode, peers []PeerConfig) {
		m.testNode = runNode(t, m.name, m.addr+"/32", m.key, []Endpoint{m.ep}, peers, func(cfg *Config) {
			cfg.AutoLinks = true
			cfg.Public = []string{m.ep.String()}
		})
	}
	start(h, []PeerConfig{a.neighbour(false), b.neighbour(false), c.neighbour(false)})
	for _, m := range all {
		start(m, []PeerConfig{h.neighbour(true)})
	}
	t.Cleanup(func() {
		if t.Failed() {
			for _, m := range append(all, h) {
				t.Logf("%s:\n%s", m.name, m.logs)
			}
		}
	})
	for _, m := range all {
		for _, o := range all {
			if o != m {
				waitFor(t, m.name+" knows "+o.name, 5*time.Second, func() bool {
					s := nodeStatus(m.Node, o.name)
					return s.Reachable && s.AutoLinks && len(s.Public) == 1
				})
			}
		}
	}
	// What the owner does with the records: a link to every node that
	// links by itself, to its endpoints, with the derived PSK.
	dead := Endpoint{UDP, freePort(t, "udp")}
	for _, m := range all {
		peers := []PeerConfig{h.neighbour(true)}
		for _, o := range all {
			if o == m {
				continue
			}
			s := nodeStatus(m.Node, o.name)
			pub, _ := keys.ParsePublicKey(s.Key)
			eps, err := ParseEndpoints(s.Public[0], UDP)
			if err != nil {
				t.Fatal(err)
			}
			switch {
			case m == a && o == c:
				eps = []Endpoint{dead} // C's address does not answer for A
			case m == c && o == a:
				eps = nil // and C has none for A
			}
			peers = append(peers, PeerConfig{Name: o.name, PublicKey: pub, Endpoints: eps})
		}
		if err := m.SetPeers(peers); err != nil {
			t.Fatal(err)
		}
	}
	waitFor(t, "A–B direct", 5*time.Second, func() bool {
		s := nodeStatus(a.Node, "B")
		return s.Reachable && s.Hops == 1 && s.Via == "B"
	})
	waitFor(t, "B–C direct", 5*time.Second, func() bool {
		s := nodeStatus(b.Node, "C")
		return s.Reachable && s.Hops == 1 && s.Via == "C"
	})
	// B's record with its new link to C reaches A a moment later: until
	// then A sees C through H, three hops.
	waitFor(t, "A reaches C in two hops", 5*time.Second, func() bool {
		s := nodeStatus(a.Node, "C")
		return s.Reachable && s.Hops == 2
	})
	expectPacket(t, a.devs.get(t, "gp-c"), c.devs.get(t, "gp-a"), "a to c around the missing link")

	h.halt()
	waitFor(t, "H gone for A", 3*time.Second, func() bool { return !nodeStatus(a.Node, "H").Reachable })
	waitFor(t, "C through B", 5*time.Second, func() bool {
		s := nodeStatus(a.Node, "C")
		return s.Reachable && s.Via == "B"
	})
	expectPacket(t, a.devs.get(t, "gp-b"), b.devs.get(t, "gp-a"), "a to b without h")
	expectPacket(t, a.devs.get(t, "gp-c"), c.devs.get(t, "gp-a"), "a to c through b without h")
	expectPacket(t, c.devs.get(t, "gp-a"), a.devs.get(t, "gp-c"), "c to a through b without h")
}
