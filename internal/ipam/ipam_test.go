package ipam

import (
	"errors"
	"net/netip"
	"testing"
)

func TestPool(t *testing.T) {
	p := NewPool(netip.MustParsePrefix("10.250.0.0/29"))
	if p.Size() != 5 || p.Gateway().String() != "10.250.0.1" {
		t.Fatalf("size %d gateway %s", p.Size(), p.Gateway())
	}
	seen := map[netip.Addr]bool{}
	for i := 0; i < 5; i++ {
		a, err := p.Allocate("u")
		if err != nil {
			t.Fatal(err)
		}
		if seen[a] || a.String() == "10.250.0.0" || a.String() == "10.250.0.1" || a.String() == "10.250.0.7" {
			t.Fatalf("bad address %s", a)
		}
		seen[a] = true
	}
	if _, err := p.Allocate("u"); !errors.Is(err, ErrExhausted) {
		t.Fatal("pool must be exhausted")
	}
	p.Release(netip.MustParseAddr("10.250.0.4"))
	if a, err := p.Allocate("v"); err != nil || a.String() != "10.250.0.4" {
		t.Fatalf("reuse after release: %s %v", a, err)
	}
	if err := p.Reserve(netip.MustParseAddr("10.250.1.1"), "x"); err == nil {
		t.Fatal("reserve outside the pool must fail")
	}
}

func TestIPAM(t *testing.T) {
	shared := netip.MustParsePrefix("10.250.0.0/29")
	extra := netip.MustParsePrefix("10.250.8.0/29")
	changes := 0
	m := New(map[string][]netip.Prefix{"openvpn": {shared, extra}, "ikev2": {shared}, "anyconnect": {extra}})
	m.OnChange = func() { changes++ }
	if len(m.Site()) != 2 || m.First("openvpn").Prefix() != shared || m.First("anyconnect").Prefix() != extra {
		t.Fatalf("site %v", m.InUse())
	}
	// A shared range is one allocator: IKEv2 fills it, OpenVPN moves on.
	for i := 0; i < 5; i++ {
		if _, p, err := m.Allocate("ikev2", netip.Prefix{}, "i"); err != nil || p.Prefix() != shared {
			t.Fatalf("ikev2 %d: %v %v", i, p, err)
		}
	}
	if _, _, err := m.Allocate("ikev2", netip.Prefix{}, "i"); !errors.Is(err, ErrExhausted) {
		t.Fatalf("ikev2 must be full: %v", err)
	}
	a, p, err := m.Allocate("openvpn", netip.Prefix{}, "o")
	if err != nil || p.Prefix() != extra || m.PoolOf(a) != p {
		t.Fatalf("openvpn: %s %v %v", a, p, err)
	}
	// Round robin: a released address is not reused at once.
	m.Release(a)
	if b, _, _ := m.Allocate("openvpn", netip.Prefix{}, "o"); b == a {
		t.Fatalf("%s reused at once", a)
	}

	// Group ranges: refused when they overlap a site range or a
	// different group range in use; forgotten with their last session.
	if _, _, err := m.Allocate("openvpn", netip.MustParsePrefix("10.250.0.0/24"), "g"); err == nil {
		t.Fatal("a group pool overlapping a site pool must be refused")
	}
	g := netip.MustParsePrefix("10.241.0.0/24")
	ga, gp, err := m.Allocate("openvpn", g, "g")
	if err != nil || gp.Prefix() != g || ga.String() != "10.241.0.2" || changes != 1 {
		t.Fatalf("group: %s %v %v changes %d", ga, gp, err, changes)
	}
	gb, _, err := m.Allocate("anyconnect", netip.MustParsePrefix("10.241.0.9/24"), "g2")
	if err != nil || m.PoolOf(gb) != gp || changes != 1 {
		t.Fatalf("same group range, another protocol: %v changes %d", err, changes)
	}
	if _, _, err := m.Allocate("openvpn", netip.MustParsePrefix("10.241.0.128/25"), "h"); err == nil {
		t.Fatal("a group pool inside another group's must be refused")
	}
	if in := m.InUse(); len(in) != 3 || in[0] != g {
		t.Fatalf("in use %v", in)
	}
	m.Release(ga)
	if changes != 1 {
		t.Fatal("the group range still has a session")
	}
	m.Release(gb)
	if in := m.InUse(); len(in) != 2 || changes != 2 {
		t.Fatalf("in use %v changes %d", in, changes)
	}
	if _, _, err := m.Allocate("openvpn", netip.MustParsePrefix("10.241.0.128/25"), "h"); err != nil {
		t.Fatalf("free again: %v", err)
	}
	u := m.Usage()
	if len(u) != 3 || u[0].Used != 5 || len(u[0].Protocols) != 2 || u[2].Protocols != nil {
		t.Fatalf("usage %+v", u)
	}
}
