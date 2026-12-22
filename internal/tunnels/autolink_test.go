package tunnels

import (
	"strings"
	"testing"

	"vpngw/internal/mesh"
	"vpngw/internal/mesh/keys"
)

func TestDialable(t *testing.T) {
	got := dialable([]string{"udp://:444", "udp://0.0.0.0:444", "udp://127.0.0.1:444", "udp://gw.example.com:444", "tls://198.51.100.7:8444", "junk"})
	if strings.Join(got, ",") != "udp://gw.example.com:444,tls://198.51.100.7:8444" {
		t.Fatalf("dialable: %v", got)
	}
}

func TestAutoPlan(t *testing.T) {
	self := mesh.NodeStatus{Name: "hub", Key: pub(t), Self: true, AutoLinks: true, Public: []string{"udp://hub.example.com:444"}}
	b := mesh.NodeStatus{Name: "b", Key: pub(t), Reachable: true, AutoLinks: true, Public: []string{"udp://b.example.com:444"}}
	old := mesh.NodeStatus{Name: "old", Key: pub(t), Reachable: true, Public: []string{"udp://old.example.com:444"}} // no automatic links
	gone := mesh.NodeStatus{Name: "gone", Key: pub(t), AutoLinks: true, Public: []string{"udp://gone.example.com:444"}}
	nat := mesh.NodeStatus{Name: "nat", Key: pub(t), Reachable: true, AutoLinks: true} // connects out only
	manual := mesh.NodeStatus{Name: "man", Key: pub(t), Reachable: true, AutoLinks: true, Public: []string{"udp://new.example.com:444"}}
	moved := mesh.NodeStatus{Name: "moved", Key: pub(t), Reachable: true, AutoLinks: true, Public: []string{"udp://moved2.example.com:444"}}
	clash := mesh.NodeStatus{Name: "B", Key: pub(t), Reachable: true, AutoLinks: true, Public: []string{"udp://x.example.com:444"}}
	peers := []Peer{
		{Name: "man", PublicKey: manual.Key, Endpoint: "10.0.0.9:444", Source: "admin"},
		{Name: "moved", PublicKey: moved.Key, Endpoint: "udp://moved.example.com:444", Source: sourceAuto},
	}
	add, update, _, skipped := autoPlan(peers, []mesh.NodeStatus{self, b, old, gone, nat, manual, moved, clash})
	var names []string
	for _, p := range add {
		names = append(names, p.Name+"="+p.Endpoint)
		if p.Source != sourceAuto {
			t.Fatalf("added %+v", p)
		}
	}
	if strings.Join(names, ",") != "b=udp://b.example.com:444,nat=" {
		t.Fatalf("added: %v", names)
	}
	if len(update) != 1 || update[0].Name != "moved" || update[0].Endpoint != "udp://moved2.example.com:444" {
		t.Fatalf("updated: %+v", update)
	}
	if !strings.Contains(skipped[clash.Key], "b") {
		t.Fatalf("skipped: %v", skipped)
	}

	// Neither end has an address: no link; a node that does not link by
	// itself makes none.
	self.Public = nil
	add, _, _, skipped = autoPlan(nil, []mesh.NodeStatus{self, nat})
	if len(add) != 0 || skipped[nat.Key] == "" {
		t.Fatalf("add %v skipped %v", add, skipped)
	}
	self.AutoLinks = false
	if add, _, _, _ := autoPlan(nil, []mesh.NodeStatus{self, b}); len(add) != 0 {
		t.Fatalf("add %v", add)
	}
}

// The manager stores the links, keeps them (with the derived PSK for the
// node), follows a renamed node, and a deleted one would come back.
func TestAutoLink(t *testing.T) {
	m := newManager(t)
	k, _ := keys.GeneratePrivateKey()
	other := mesh.NodeStatus{Name: "dc1", Key: k.Public().String(), Reachable: true, AutoLinks: true, Public: []string{"udp://dc1.example.com:444"}}
	m.nodes = func() []mesh.NodeStatus {
		return []mesh.NodeStatus{{Name: m.SiteName(), Key: m.PublicKey(), Self: true, AutoLinks: true, Public: []string{"udp://vpn.example.com:444"}}, other}
	}
	m.autoLink()
	ps := m.Peers()
	if len(ps) != 1 || ps[0].Name != "dc1" || ps[0].Source != sourceAuto || ps[0].Endpoint != "udp://dc1.example.com:444" {
		t.Fatalf("peers %+v", ps)
	}
	mp := m.meshPeers(ps)
	mine, _ := keys.ParsePrivateKey(must(m.NodeKey()))
	want, _ := mesh.AutoPSK(k, mine.Public())
	if len(mp) != 1 || mp[0].PSK != want {
		t.Fatal("the link's PSK is not the one the other end derives")
	}
	if !m.Relinks(ps[0]) {
		t.Fatal("a deleted automatic link of a node in the mesh comes back")
	}

	other.Name = "dc-one"
	other.Public = []string{"tls://dc1.example.com:8444"}
	m.autoLink()
	ps = m.Peers()
	if len(ps) != 1 || ps[0].Name != "dc-one" || ps[0].Endpoint != "tls://dc1.example.com:8444" || ps[0].Source != sourceAuto {
		t.Fatalf("peers after the node changed %+v", ps)
	}

	// Disabled, it stays disabled; changed by hand, it no longer follows.
	ps[0].Disabled = true
	if err := m.Save(ps[0]); err != nil {
		t.Fatal(err)
	}
	other.Public = []string{"udp://elsewhere.example.com:444"}
	m.autoLink()
	if ps = m.Peers(); !ps[0].Disabled || ps[0].Source != sourceAuto {
		t.Fatalf("disabled link %+v", ps[0])
	}

	// Off: nothing is made.
	m2 := newManager(t, "TUNNEL_AUTO_LINKS", "false")
	m2.nodes = m.nodes
	m2.autoLink()
	if len(m2.Peers()) != 0 {
		t.Fatal("automatic links made while off")
	}
}

func must(s string, err error) string {
	if err != nil {
		panic(err)
	}
	return s
}
