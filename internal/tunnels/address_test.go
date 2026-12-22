package tunnels

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"vpngw/internal/mesh"
	"vpngw/internal/mesh/keys"
)

// The automatic address is candidate 0 of the key (what nodes always
// derived), kept in the database: a new key keeps it.
func TestAutoAddressKept(t *testing.T) {
	m := newManager(t, "TUNNEL_ADDRESS", "")
	a, auto := m.NodeAddress()
	if !auto || a.Addr() != addressCandidate(m.PublicKey(), 0) || a.Bits() != 32 {
		t.Fatalf("address %s auto %v", a, auto)
	}
	if _, _, err := m.NewKey(context.Background()); err != nil {
		t.Fatal(err)
	}
	m.addr = addrCache{} // as after a restart of the gateway
	if b, _ := m.NodeAddress(); b != a {
		t.Fatalf("a new key moved the address %s to %s", a, b)
	}
	if b, auto := newManager(t, "TUNNEL_ADDRESS", "10.255.9.9").NodeAddress(); auto || b.String() != "10.255.9.9/32" {
		t.Fatalf("TUNNEL_ADDRESS: %s auto %v", b, auto)
	}
}

func TestAddressCandidates(t *testing.T) {
	seen := map[netip.Addr]bool{}
	for i := range 50 {
		a := addressCandidate("key", i)
		b := a.As4()
		if b[0] != 10 || b[1] != 255 || b[3] == 0 || b[3] == 255 {
			t.Fatalf("candidate %d: %s", i, a)
		}
		seen[a] = true
	}
	if len(seen) < 45 {
		t.Fatalf("only %d different candidates of 50", len(seen))
	}
	first := addressCandidate("key", 0)
	if a, ok := freeAddress("key", func(a netip.Addr) bool { return a == first }); !ok || a != addressCandidate("key", 1) {
		t.Fatalf("free address %s", a)
	}
}

// A clash moves the node with the automatic address when the other's is set
// by hand; between two automatic ones the higher key moves.
func TestResolveClash(t *testing.T) {
	m := newManager(t, "TUNNEL_ADDRESS", "")
	var journal []string
	m.Audit = func(level, msg string) { journal = append(journal, level+": "+msg) }
	self, _ := m.NodeAddress()
	key := m.PublicKey()
	nodes := func(other mesh.NodeStatus) []mesh.NodeStatus {
		cur, _ := m.NodeAddress()
		return []mesh.NodeStatus{{Name: "me", Self: true, Key: key, Addr: cur.Addr()}, other,
			{Name: "far", Key: "far", Addr: addressCandidate(key, 1)}}
	}
	lower := mesh.NodeStatus{Name: "low", Key: "", Addr: self.Addr()}    // sorts before any key
	higher := mesh.NodeStatus{Name: "high", Key: "~", Addr: self.Addr()} // after any key
	if a, _ := m.resolveClash(nodes(higher)); a.IsValid() {
		t.Fatalf("moved to %s for a node with a higher key", a)
	}
	a, with := m.resolveClash(nodes(lower))
	if !a.IsValid() || with != "low" || a == self.Addr() || a == addressCandidate(key, 1) {
		t.Fatalf("moved to %s (with %s); candidate 1 is taken by far", a, with)
	}
	if cur, _ := m.NodeAddress(); cur.Addr() != a {
		t.Fatalf("the node uses %s, moved to %s", cur, a)
	}
	// Set by hand elsewhere: this node gives way even with the lower key.
	fixed := mesh.NodeStatus{Name: "fixed", Key: "~", Addr: a, AddrFixed: true}
	m.nodes = func() []mesh.NodeStatus { return nodes(fixed) }
	m.checkAddress()
	if cur, _ := m.NodeAddress(); cur.Addr() == a {
		t.Fatal("did not give way to an address set by hand")
	}
	if len(journal) != 1 || !strings.Contains(journal[0], "also used by node fixed: this node moved to") {
		t.Fatalf("journal %q", journal)
	}
	// Set by hand here: it never moves; two such nodes are a problem.
	h := newManager(t, "TUNNEL_ADDRESS", "10.255.9.9")
	other := mesh.NodeStatus{Name: "other", Key: "", Addr: netip.MustParseAddr("10.255.9.9")}
	h.nodes = func() []mesh.NodeStatus {
		return []mesh.NodeStatus{{Name: "me", Self: true, Key: h.PublicKey(), Addr: netip.MustParseAddr("10.255.9.9"), AddrFixed: true}, other}
	}
	if a, _ := h.resolveClash(h.Nodes()); a.IsValid() {
		t.Fatalf("an address set by hand moved to %s", a)
	}
	if p := h.AddressClashes(); len(p) != 0 {
		t.Fatalf("the other node moves, yet: %q", p)
	}
	other.AddrFixed = true
	if p := h.AddressClashes(); len(p) != 1 || !strings.Contains(p[0], "10.255.9.9 set by hand") {
		t.Fatalf("clashes %q", p)
	}
}

// A node joining with an automatic address that is taken gets a free one;
// one set by hand is refused.
func TestJoinMovesAddress(t *testing.T) {
	m := newManager(t, "NODE_NAME", "gw", "TUNNEL_LISTEN", "0.0.0.0:444")
	taken := netip.MustParseAddr("10.255.1.1")
	m.nodes = func() []mesh.NodeStatus {
		return []mesh.NodeStatus{{Name: "gw", Self: true, Key: m.PublicKey(), Addr: netip.MustParseAddr("10.255.250.1")},
			{Name: "dc1", Key: pub(t), Iface: "gp-dc1", Addr: taken}}
	}
	s, _, err := m.Invite(time.Hour, "admin", "")
	if err != nil {
		t.Fatal(err)
	}
	inv, _ := mesh.ParseInvitation(s)
	key := pub(t)
	if a := m.answerJoin(inv.JoinKey.Public(), mesh.JoinRequest{Key: key, Name: "site", Address: "10.255.250.1"}, mesh.ProtocolVersion); a == nil ||
		!strings.Contains(a.Error, "set by hand there (TUNNEL_ADDRESS), is used by node gw") {
		t.Fatalf("a fixed address that is taken: %+v", a)
	}
	a := m.answerJoin(inv.JoinKey.Public(), mesh.JoinRequest{Key: key, Name: "site", Address: taken.String(), AddrAuto: true}, mesh.ProtocolVersion)
	if a == nil || a.Error != "" || a.Address == "" || a.Address == taken.String() || a.Address == "10.255.250.1" {
		t.Fatalf("answer %+v", a)
	}
	free := mesh.JoinRequest{Key: pub(t), Name: "site2", Address: "10.255.3.3", AddrAuto: true}
	s2, _, _ := m.Invite(time.Hour, "admin", "")
	inv2, _ := mesh.ParseInvitation(s2)
	if a := m.answerJoin(inv2.JoinKey.Public(), free, mesh.ProtocolVersion); a == nil || a.Error != "" || a.Address != "" {
		t.Fatalf("a free address moved: %+v", a)
	}
}

func TestPathMTUKept(t *testing.T) {
	m := newManager(t)
	k, _ := keys.GeneratePrivateKey()
	if n := m.knownPathMTU(k.Public()); n != 0 {
		t.Fatalf("nothing found yet: %d", n)
	}
	m.keepPathMTU(k.Public(), "dc1", 1260)
	if n := m.knownPathMTU(k.Public()); n != 1260 {
		t.Fatalf("kept %d", n)
	}
	cfg, err := m.nodeConfig()
	if err != nil || cfg.KnownPathMTU == nil || cfg.KnownPathMTU(k.Public()) != 1260 || cfg.OnPathMTU == nil {
		t.Fatalf("node config does not use the kept sizes: %v", err)
	}
}
