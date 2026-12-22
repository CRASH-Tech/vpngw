package tunnels

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"vpngw/internal/mesh"
)

func TestMeshMap(t *testing.T) {
	m := newManager(t, "TUNNEL_EXPORTS", "10.1.0.0/16", "TUNNEL_POLICY", "10.90.0.0/24 failover SITE2 SITE1; 10.91.0.0/24 deny SITE2")
	m.LocalSessions = func() []MeshSession { return []MeshSession{{User: "alice"}, {User: "bob"}} }
	self := m.PublicKey()
	k1, k2, k3 := pub(t), pub(t), pub(t)
	upd := time.Now()
	m.nodes = func() []mesh.NodeStatus {
		return []mesh.NodeStatus{
			{Name: "vpn", Key: self, Self: true, Reachable: true, AllowsUs: true, Exports: []netip.Prefix{pfx("10.1.0.0/16")}},
			{Name: "SITE1", Key: k1, Iface: "gp-site1", Reachable: true, Hops: 1, Path: []string{"SITE1"}, AllowsUs: true, Exit: true, Sessions: 4, Updated: upd,
				Exports: []netip.Prefix{pfx("10.201.0.0/24"), pfx("10.90.0.0/24"), pfx("10.91.0.0/24"), pfx("10.200.0.0/24"), pfx("0.0.0.0/0")},
				Links:   []mesh.NodeLink{{Key: k2, State: "up", RTT: 20 * time.Millisecond, Rx: 1000, Tx: 1000}, {Key: self, State: "up"}}},
			{Name: "SITE2", Key: k2, Iface: "gp-site2", Reachable: true, Hops: 2, Path: []string{"SITE1", "SITE2"}, AllowsUs: true, Updated: upd,
				Exports: []netip.Prefix{pfx("10.90.0.0/24"), pfx("10.91.0.0/24"), pfx("10.200.0.0/24")},
				Links:   []mesh.NodeLink{{Key: k1, State: "degraded", RTT: 30 * time.Millisecond}}},
			{Name: "SITE3", Key: k3, Iface: "gp-site3", Reachable: true, Hops: 2, AllowsUs: false, Exports: []netip.Prefix{pfx("10.203.0.0/24")}},
		}
	}
	if err := m.SavePositions(map[string]MapPos{k1: {X: 10, Y: 20}}); err != nil {
		t.Fatal(err)
	}
	mm := m.Map()
	if mm.Self != self || len(mm.Nodes) != 4 {
		t.Fatalf("map %+v", mm)
	}
	roles := map[string]string{}
	for _, n := range mm.Nodes {
		for _, e := range n.Exports {
			roles[n.Name+" "+e.Prefix] = e.Role
		}
	}
	want := map[string]string{
		"vpn 10.1.0.0/16":     "here",
		"SITE1 10.201.0.0/24": "active",
		"SITE1 10.90.0.0/24":  "backup", // failover SITE2 then SITE1
		"SITE2 10.90.0.0/24":  "active",
		"SITE2 10.91.0.0/24":  "rule", // denied
		"SITE1 10.91.0.0/24":  "active",
		"SITE1 10.200.0.0/24": "balance", // two offer it, no rule
		"SITE2 10.200.0.0/24": "balance",
		"SITE1 0.0.0.0/0":     "host", // the internet leaves through this host without a rule
		"SITE3 10.203.0.0/24": "acl",
	}
	for k, v := range want {
		if roles[k] != v {
			t.Errorf("%s: role %q, want %q", k, roles[k], v)
		}
	}
	n := map[string]MapNode{}
	for _, x := range mm.Nodes {
		n[x.Name] = x
	}
	if n["vpn"].Sessions != 2 || n["SITE1"].Sessions != 4 || n["SITE1"].Pos == nil || n["SITE1"].Pos.X != 10 || n["SITE2"].Pos != nil {
		t.Errorf("nodes %+v", n)
	}
	// One link SITE1–SITE2 (told by both ends), SITE1–vpn as SITE1 tells it
	// (this node has no running node, so no own links).
	links := map[string]MapLink{}
	for _, l := range mm.Links {
		links[l.A+l.B] = l
	}
	a, b := linkID(k1, k2)
	if l, ok := links[a+b]; !ok || len(mm.Links) != 2 || l.RTT == 0 {
		t.Fatalf("links %+v", mm.Links)
	}
	// Throughput from the counters of successive records.
	m.nodes = func() []mesh.NodeStatus {
		ns := []mesh.NodeStatus{{Name: "vpn", Key: self, Self: true, Reachable: true, AllowsUs: true}}
		return append(ns, mesh.NodeStatus{Name: "SITE1", Key: k1, Reachable: true, AllowsUs: true, Updated: upd.Add(10 * time.Second),
			Links: []mesh.NodeLink{{Key: k2, State: "up", Rx: 6000, Tx: 6000}}})
	}
	for _, l := range m.Map().Links {
		if l.A == a && l.B == b && (l.Rate < 999 || l.Rate > 1001) {
			t.Errorf("rate %v, want 1000 B/s", l.Rate)
		}
	}
}

// The map tells where nodes are (address, country), what is behind them,
// and the traffic and capacity of a link each way.
func TestMeshMapDetails(t *testing.T) {
	m := newManager(t, "NODE_COUNTRY", "lv", "TUNNEL_BANDWIDTH", "1G/100M")
	self := m.PublicKey()
	k1, k2 := pub(t), pub(t)
	upd := time.Now()
	resolved := map[string]string{"site2.example.net": "203.0.113.9"}
	m.hosts.resolve = func(_ context.Context, name string) (netip.Addr, error) {
		if a, ok := resolved[name]; ok {
			return netip.MustParseAddr(a), nil
		}
		return netip.Addr{}, errors.New("no such host")
	}
	ab := m.About()
	if ab.Country != "LV" || ab.Bandwidth.Down != 1e9 || ab.Bandwidth.Up != 1e8 {
		t.Fatalf("about %+v", ab)
	}
	nodes := func(rx, tx uint64, at time.Time) []mesh.NodeStatus {
		return []mesh.NodeStatus{
			{Name: "vpn", Key: self, Self: true, Reachable: true, AllowsUs: true, About: ab,
				Sources: mesh.Sources{Pools: []netip.Prefix{pfx("10.250.0.0/18")}, Transit: []netip.Prefix{pfx("10.221.0.0/24")}}},
			// SITE1 tells where it sees this node and SITE2 from.
			{Name: "SITE1", Key: k1, Reachable: true, AllowsUs: true, Updated: at, About: mesh.About{Bandwidth: mesh.Bandwidth{Down: 5e8, Up: 5e8}},
				Public: []string{"udp://site1.example.net:444"},
				Links: []mesh.NodeLink{{Key: self, State: "up", Seen: "10.0.0.5"}, {Key: self, Seen: "81.198.1.1"},
					{Key: k2, State: "up", Rx: rx, Tx: tx, Seen: "site2.example.net"}},
				Sources: mesh.Sources{Routed: []netip.Prefix{pfx("10.240.0.0/20")}}},
			{Name: "SITE2", Key: k2, Reachable: true, AllowsUs: true, Updated: at, Public: []string{"udp://site2.example.net:444"}},
		}
	}
	m.nodes = func() []mesh.NodeStatus { return nodes(1000, 2000, upd) }
	m.Map()
	time.Sleep(50 * time.Millisecond) // the names resolved in the background
	m.nodes = func() []mesh.NodeStatus { return nodes(1000+8000, 2000+800, upd.Add(8*time.Second)) }
	mm := m.Map()
	n := map[string]MapNode{}
	for _, x := range mm.Nodes {
		n[x.Name] = x
	}
	me := n["vpn"]
	if me.Seen != "81.198.1.1" || me.Country != "LV" || !me.CountrySet || me.Bandwidth == nil || me.Bandwidth.Up != 1e8 ||
		len(me.Pools) != 1 || len(me.Transit) != 1 {
		t.Errorf("this node %+v", me)
	}
	if s := n["SITE1"]; s.Seen != "" || s.Country != "" || s.CountrySet || len(s.Routed) != 1 || len(s.Public) != 1 {
		t.Errorf("SITE1 %+v (its name does not resolve)", s)
	}
	if s := n["SITE2"]; s.Seen != "203.0.113.9" || s.Bandwidth != nil {
		t.Errorf("SITE2 %+v", s)
	}
	a, b := linkID(k1, k2)
	for _, l := range mm.Links {
		if l.A != a || l.B != b {
			continue
		}
		// SITE1 got 1000 B/s from SITE2 and sent 100 B/s to it.
		fromSite1, toSite1 := l.AB, l.BA
		if a != k1 {
			fromSite1, toSite1 = l.BA, l.AB
		}
		if fromSite1 < 99 || fromSite1 > 101 || toSite1 < 999 || toSite1 > 1001 {
			t.Errorf("SITE1→SITE2 %v B/s, SITE2→SITE1 %v B/s", fromSite1, toSite1)
		}
		// SITE2's uplink is not known: SITE1's alone limits both ways.
		if l.CapAB != 5e8 || l.CapBA != 5e8 {
			t.Errorf("capacity %d / %d", l.CapAB, l.CapBA)
		}
	}
	if capacity(1e8, 1e9) != 1e8 || capacity(0, 1e9) != 1e9 || capacity(0, 0) != 0 {
		t.Error("capacity")
	}
}
