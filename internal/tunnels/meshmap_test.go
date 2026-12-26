package tunnels

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"vpngw/internal/mesh"
)

func TestMeshMap(t *testing.T) {
	m := newManager(t, "TUNNEL_EXPORTS", "10.1.0.0/16")
	m.LocalSessions = func() []MeshSession { return []MeshSession{{User: "alice"}, {User: "bob"}} }
	self := m.PublicKey()
	k1, k2, k3 := pub(t), pub(t), pub(t)
	upd := time.Now()
	m.nodes = func() []mesh.NodeStatus {
		return []mesh.NodeStatus{
			{Name: "vpn", Key: self, Self: true, Reachable: true, Exports: []netip.Prefix{pfx("10.1.0.0/16")}},
			{Name: "SITE1", Key: k1, Iface: "gp-site1", Reachable: true, Hops: 1, Cost: 10, Path: []string{"SITE1"}, Exit: true, Sessions: 4, Updated: upd,
				Exports: []netip.Prefix{pfx("10.201.0.0/24"), pfx("10.90.0.0/24"), pfx("10.91.0.0/24"), pfx("10.200.0.0/24"), pfx("0.0.0.0/0")},
				Links:   []mesh.NodeLink{{Key: k2, State: "up", RTT: 20 * time.Millisecond, Rx: 1000, Tx: 1000}, {Key: self, State: "up"}}},
			{Name: "SITE2", Key: k2, Iface: "gp-site2", Reachable: true, Hops: 2, Cost: 30, Path: []string{"SITE1", "SITE2"}, Updated: upd,
				Exports: []netip.Prefix{pfx("10.90.0.0/24"), pfx("10.91.0.0/24"), pfx("10.200.0.0/24")},
				Links:   []mesh.NodeLink{{Key: k1, State: "degraded", RTT: 30 * time.Millisecond}}},
			{Name: "SITE3", Key: k3, Iface: "gp-site3", Reachable: true, Hops: 2, Exports: []netip.Prefix{pfx("10.203.0.0/24"), pfx("10.200.0.0/24"), pfx("10.201.0.0/24")},
				Backup: []netip.Prefix{pfx("10.200.0.0/24"), pfx("10.201.0.0/24")}},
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
		"SITE1 10.201.0.0/24": "active", // SITE3 offers it as a backup only
		"SITE3 10.201.0.0/24": "backup",
		"SITE1 10.90.0.0/24":  "active", // the nearer one
		"SITE2 10.90.0.0/24":  "backup",
		"SITE1 10.200.0.0/24": "active",
		"SITE2 10.200.0.0/24": "backup",
		"SITE1 0.0.0.0/0":     "host", // the internet leaves through this host without vpnGateway
		"SITE3 10.203.0.0/24": "active",
		"SITE3 10.200.0.0/24": "backup", // offered as a backup, after the two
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
	// A node that went away keeps its last record, links and all; the
	// other end no longer lists the link: down, as routing has it.
	m.nodes = func() []mesh.NodeStatus {
		return []mesh.NodeStatus{
			{Name: "vpn", Key: self, Self: true, Reachable: true},
			{Name: "SITE1", Key: k1, Reachable: true, Updated: upd, Links: []mesh.NodeLink{{Key: k3, State: "up"}}},
			{Name: "GONE", Key: k2, Updated: upd.Add(-time.Hour), Links: []mesh.NodeLink{{Key: k1, State: "up", RTT: 20 * time.Millisecond}, {Key: k3, State: "up"}}},
			{Name: "SITE3", Key: k3, Reachable: true, Updated: upd, Links: []mesh.NodeLink{{Key: k1, State: "up"}}},
		}
	}
	states := map[string]string{}
	for _, l := range m.Map().Links {
		states[l.A+l.B] = l.State
	}
	gone1, gone3, live := a+b, strings.Join(sortedPair(k2, k3), ""), strings.Join(sortedPair(k1, k3), "")
	if states[gone1] != "down" || states[gone3] != "down" || states[live] != "up" {
		t.Fatalf("a node gone: %v", states)
	}
	// Throughput from the counters of successive records.
	m.nodes = func() []mesh.NodeStatus {
		ns := []mesh.NodeStatus{{Name: "vpn", Key: self, Self: true, Reachable: true}}
		return append(ns, mesh.NodeStatus{Name: "SITE1", Key: k1, Reachable: true, Updated: upd.Add(10 * time.Second),
			Links: []mesh.NodeLink{{Key: k2, State: "up", Rx: 6000, Tx: 6000}}})
	}
	for _, l := range m.Map().Links {
		if l.A == a && l.B == b && (l.Rate < 999 || l.Rate > 1001) {
			t.Errorf("rate %v, want 1000 B/s", l.Rate)
		}
	}
}

// The map tells where nodes are, what is behind them, and the traffic of a
// link each way.
func TestMeshMapDetails(t *testing.T) {
	m := newManager(t)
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
	nodes := func(rx, tx uint64, at time.Time) []mesh.NodeStatus {
		return []mesh.NodeStatus{
			{Name: "vpn", Key: self, Self: true, Reachable: true,
				Sources: mesh.Sources{Pools: []netip.Prefix{pfx("10.250.0.0/18")}, Transit: []netip.Prefix{pfx("10.221.0.0/24")}}},
			// SITE1 tells where it sees this node and SITE2 from.
			{Name: "SITE1", Key: k1, Reachable: true, Updated: at,
				Public: []string{"udp://site1.example.net:444"},
				Links: []mesh.NodeLink{{Key: self, State: "up", Seen: "10.0.0.5"}, {Key: self, Seen: "81.198.1.1"},
					{Key: k2, State: "up", Rx: rx, Tx: tx, Seen: "site2.example.net"}},
				Sources: mesh.Sources{Routed: []netip.Prefix{pfx("10.240.0.0/20")}}},
			// SITE2 lists the link too (a link is up when both ends do), its counters the other way round.
			{Name: "SITE2", Key: k2, Reachable: true, Updated: at, Public: []string{"udp://site2.example.net:444"},
				Links: []mesh.NodeLink{{Key: k1, State: "up", Rx: tx, Tx: rx}}},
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
	if me.Seen != "81.198.1.1" || len(me.Pools) != 1 || len(me.Transit) != 1 {
		t.Errorf("this node %+v", me)
	}
	if s := n["SITE1"]; s.Seen != "" || s.Country != "" || len(s.Routed) != 1 || len(s.Public) != 1 {
		t.Errorf("SITE1 %+v (its name does not resolve)", s)
	}
	if s := n["SITE2"]; s.Seen != "203.0.113.9" {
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
	}
}

func sortedPair(a, b string) []string {
	a, b = linkID(a, b)
	return []string{a, b}
}
