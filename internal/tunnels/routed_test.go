package tunnels

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"vpngw/internal/mesh"
)

// Listed sources other nodes announce are routed into their interfaces;
// a range two nodes announce, and one nobody announces, are problems.
func TestRoutedPlan(t *testing.T) {
	m := newManager(t, "ROUTED_SOURCES", "10.250.0.0/16 10.221.0.0/25 10.242.0.0/20 10.99.0.0/16",
		"TUNNEL_EXPORTS", "10.210.0.0/24", "TUNNEL_LOCAL_NETWORKS", "10.202.0.0/24")
	m.nodes = func() []mesh.NodeStatus {
		return []mesh.NodeStatus{
			{Name: "vpn-test3", Self: true, Sources: mesh.Sources{Pools: []netip.Prefix{pfx("10.242.0.0/20")}}},
			{Name: "vpn-test", Iface: "gp-vpn-test", Reachable: true, Sources: mesh.Sources{Pools: []netip.Prefix{pfx("10.250.0.0/18")}}},
			{Name: "vpn-test2", Iface: "gp-vpn-test2", Reachable: true,
				Sources: mesh.Sources{Pools: []netip.Prefix{pfx("10.250.64.0/18")}, Transit: []netip.Prefix{pfx("10.221.0.0/24")}}},
			{Name: "vpn-test4", Iface: "gp-vpn-test4", Sources: mesh.Sources{Pools: []netip.Prefix{pfx("10.250.0.0/18")}}},
		}
	}
	routes, problems := m.routedPlan()
	want := []SourceRoute{{Prefix: pfx("10.221.0.0/25"), Dev: "gp-vpn-test2", Node: "vpn-test2"},
		{Prefix: pfx("10.250.64.0/18"), Dev: "gp-vpn-test2", Node: "vpn-test2"}}
	if !slices.Equal(routes, want) {
		t.Errorf("routes %+v, want %+v", routes, want)
	}
	all := strings.Join(problems, "\n")
	for _, w := range []string{
		"ROUTED_SOURCES 10.250.0.0/16: several nodes announce the same addresses (10.250.0.0/18: VPN pool of vpn-test, vpn-test4)",
		"ROUTED_SOURCES 10.99.0.0/16: no node announces it",
	} {
		if !strings.Contains(all, w) {
			t.Errorf("problems lack %q:\n%s", w, all)
		}
	}
	if len(problems) != 2 {
		t.Errorf("problems: %q", problems)
	}

	// The LAN routers of this node's networks route the sources back to it.
	lan := m.LANRoutes(func(a netip.Addr) (string, netip.Addr) {
		switch {
		case pfx("10.210.0.0/24").Contains(a):
			return "br-dc", netip.MustParseAddr("10.210.0.1")
		case pfx("10.202.0.0/24").Contains(a):
			return "br-lan", netip.MustParseAddr("10.202.0.1")
		}
		return "", netip.Addr{}
	})
	if len(lan) != 2 || lan[0].Via.String() != "10.202.0.1" || lan[1].Dev != "br-dc" || len(lan[1].Sources) != 4 {
		t.Errorf("LAN routes: %+v", lan)
	}
}

// Without ROUTED_SOURCES nothing is routed and nothing is wrong.
func TestRoutedPlanEmpty(t *testing.T) {
	m := newManager(t)
	if r, p := m.routedPlan(); r != nil || p != nil {
		t.Fatalf("%v %v", r, p)
	}
	if s := m.Sources(); s.Routed != nil || s.Pools != nil {
		t.Fatalf("sources: %+v", s)
	}
}
