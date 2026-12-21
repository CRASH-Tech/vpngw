package tunnels

import (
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
