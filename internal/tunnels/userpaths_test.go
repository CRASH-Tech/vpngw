package tunnels

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	"vpngw/internal/mesh"
	"vpngw/internal/policy"
)

func userPathsManager(t *testing.T) *Manager {
	m := newManager(t, "TUNNEL_EXPORTS", "10.1.0.0/16 0.0.0.0/0", "TUNNEL_POLICY", "10.90.0.0/24 failover SITE2 SITE1")
	m.nodes = func() []mesh.NodeStatus {
		return []mesh.NodeStatus{
			{Name: "vpn", Key: m.PublicKey(), Self: true, Reachable: true, AllowsUs: true, Exports: []netip.Prefix{pfx("10.1.0.0/16"), pfx("0.0.0.0/0")}},
			{Name: "SITE1", Iface: "gp-site1", Reachable: true, Hops: 1, Path: []string{"SITE1"}, AllowsUs: true, Exit: true,
				Exports: []netip.Prefix{pfx("10.201.0.0/24"), pfx("10.90.0.0/24"), pfx("0.0.0.0/0")}},
			{Name: "SITE2", Iface: "gp-site2", Reachable: true, Hops: 2, Path: []string{"SITE1", "SITE2"}, AllowsUs: true,
				Exports: []netip.Prefix{pfx("10.90.0.0/24")}},
		}
	}
	return m
}

func routesByPrefix(up UserPaths) map[string]UserRoute {
	out := map[string]UserRoute{}
	for _, r := range up.Routes {
		out[r.Prefix] = r
	}
	return out
}

func TestUserPaths(t *testing.T) {
	m := userPathsManager(t)
	pin, err := policy.ParseRule("0.0.0.0/0 pin SITE1")
	if err != nil {
		t.Fatal(err)
	}
	m.LocalUser = func(ip netip.Addr) (LocalUser, bool) {
		if ip != netip.MustParseAddr("10.250.0.2") {
			return LocalUser{}, false
		}
		return LocalUser{Session: MeshSession{User: "alice", Addr: ip.String()}, Key: "alice", Rules: []policy.Rule{pin},
			Allow: []netip.Prefix{pfx("0.0.0.0/0")},
			Usage: []IfaceTraffic{{Iface: "eth1", Out: 5, In: 7}, {Iface: "gp-site1", Out: 100, In: 1000}}}, true
	}
	// Asked through the query, as another node would.
	up, err := m.UserPaths(context.Background(), m.PublicKey(), netip.MustParseAddr("10.250.0.2"))
	if err != nil {
		t.Fatal(err)
	}
	if up.Node != "vpn" || up.Session.User != "alice" || up.Session.Node != "vpn" {
		t.Errorf("who: %+v", up)
	}
	rs := routesByPrefix(up)
	if r := rs["0.0.0.0/0"]; !r.Internet || r.Exit != "SITE1" || len(r.Networks) != 0 || r.Rule == "" {
		t.Errorf("internet: %+v", r)
	}
	if r := rs["10.1.0.0/16"]; !r.Host || r.Exit != "vpn" {
		t.Errorf("own network: %+v", r)
	}
	if r := rs["10.201.0.0/24"]; r.Exit != "SITE1" || r.Host {
		t.Errorf("site network: %+v", r)
	}
	if r := rs["10.90.0.0/24"]; r.Exit != "SITE2" || strings.Join(r.Backups, ",") != "SITE1" || !strings.Contains(r.Rule, "failover") {
		t.Errorf("failover network: %+v", r)
	}
	// Private networks nobody offers: this node's own routes.
	rest := rs[""]
	if !rest.Host || rest.Exit != "vpn" || !strings.Contains(strings.Join(rest.Networks, " "), "192.168.0.0/16") ||
		!strings.Contains(strings.Join(rest.Networks, " "), "10.0.0.0/8") || len(rest.Networks) > 6 {
		t.Errorf("the rest: %+v", rest)
	}
	// Ways out: busiest first; SITE2 is two hops away; one entry for this node.
	if len(up.Exits) != 3 {
		t.Fatalf("exits %+v", up.Exits)
	}
	e0, e1, e2 := up.Exits[0], up.Exits[1], up.Exits[2]
	if e0.Node != "SITE1" || e0.Iface != "gp-site1" || e0.In != 1000 || e0.Out != 100 || strings.Join(e0.Path, ",") != "SITE1" {
		t.Errorf("first exit %+v", e0)
	}
	if !e1.Self || e1.Node != "vpn" || e1.Iface != "eth1" || e1.In != 7 {
		t.Errorf("second exit %+v", e1)
	}
	if e2.Node != "SITE2" || strings.Join(e2.Path, ",") != "SITE1,SITE2" || e2.In+e2.Out != 0 || !e2.Reachable {
		t.Errorf("third exit %+v", e2)
	}

	if _, err := m.UserPaths(context.Background(), m.PublicKey(), netip.MustParseAddr("10.250.0.9")); err == nil {
		t.Error("a session that is not there")
	}
}

func TestUserPathsNarrow(t *testing.T) {
	m := userPathsManager(t)
	pl := m.Planner()
	up := pl.Paths(LocalUser{Key: "bob", Allow: []netip.Prefix{pfx("10.90.0.0/25")}})
	if len(up.Routes) != 1 { // all it may reach is offered: no rest
		t.Fatalf("routes %+v", up.Routes)
	}
	r := up.Routes[0]
	if r.Prefix != "10.90.0.0/24" || strings.Join(r.Networks, ",") != "10.90.0.0/25" || r.Exit != "SITE2" || r.Internet {
		t.Errorf("route %+v", r)
	}
	var names []string
	for _, e := range up.Exits {
		names = append(names, e.Node)
	}
	if strings.Join(names, ",") != "SITE2,SITE1" {
		t.Errorf("exits %v: the one in use and its backup, not this node", names)
	}
}
