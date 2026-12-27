package tunnels

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"vpngw/internal/mesh"
)

// A network this node offers as a backup: its own clients too reach it
// through the node offering it without the mark, and by this host only
// while there is none.
func TestOwnBackup(t *testing.T) {
	m := newManager(t, "TUNNEL_EXPORTS", "10.1.0.0/16, 10.2.0.0/16 backup, 10.3.0.0/16 backup, 10.4.0.0/16 backup, 10.5.0.0/24 backup transit, 0.0.0.0/0")
	m.hold = time.Hour
	up := map[string]bool{"lat": true, "far": true}
	m.nodes = func() []mesh.NodeStatus {
		return []mesh.NodeStatus{
			{Name: "vpn", Key: m.PublicKey(), Self: true, Reachable: true, Exports: m.Exports(), Backup: m.Backup()},
			{Name: "lat", Key: "k1", Iface: "gp-lat", Reachable: up["lat"], Cost: 50, Path: []string{"lat"},
				Exports: []netip.Prefix{pfx("10.1.0.0/16"), pfx("10.4.0.0/16"), pfx("10.5.0.0/24"), pfx("0.0.0.0/0")}},
			{Name: "far", Key: "k2", Iface: "gp-far", Reachable: up["far"], Cost: 5, Path: []string{"far"},
				Exports: []netip.Prefix{pfx("10.3.0.0/16"), pfx("10.4.0.0/16")}, Backup: []netip.Prefix{pfx("10.3.0.0/16"), pfx("10.4.0.0/16")}},
		}
	}
	want := func(what string, nets map[string]string) {
		t.Helper()
		for _, h := range m.Planner().Plan("lat") {
			w, ok := nets[h.Prefix.String()]
			if ok && (h.Node != w || h.Host != (w == "vpn") || h.Drop) {
				t.Errorf("%s: %s through %s (host %v, drop %v), want %s", what, h.Prefix, h.Node, h.Host, h.Drop, w)
			}
		}
	}
	want("lat up", map[string]string{
		"10.1.0.0/16": "vpn", // its own, without the mark
		"10.2.0.0/16": "vpn", // nobody else offers it
		"10.3.0.0/16": "vpn", // another backup: this host first
		"10.4.0.0/16": "lat",
		"10.5.0.0/24": "vpn", // its transit network never leaves it
		"0.0.0.0/0":   "lat",
	})
	if got := fmt.Sprint(m.HostNetworks()); got != "[10.1.0.0/16 10.5.0.0/24]" {
		t.Errorf("host networks %s", got)
	}

	tr := trace(t, m, TraceQuery{Dst: "10.4.7.7"})
	if tr.Kind != "mesh" || tr.Exit != "lat" || roles(tr) != "lat=in use,vpn=backup,far=backup" {
		t.Errorf("trace %+v", tr)
	}
	if s := strings.Join(tr.Steps, " "); !strings.Contains(s, "as a backup: its host takes it only while") {
		t.Errorf("steps %s", s)
	}
	tr = trace(t, m, TraceQuery{Dst: "10.2.7.7"})
	if len(tr.Exits) != 1 || tr.Exits[0].Role != "in use" || !tr.Exits[0].Backup {
		t.Errorf("the only exit is a backup in use: %+v", tr.Exits)
	}
	if s := strings.Join(tr.Steps, " "); tr.Kind != "host" || tr.Exit != "vpn" || !strings.Contains(s, "no other node does") {
		t.Errorf("trace %+v", tr)
	}
	role := func(prefix string) string {
		for _, e := range m.Map().Nodes[0].Exports {
			if e.Prefix == prefix {
				return e.Role
			}
		}
		return ""
	}
	if a, b, c := role("10.1.0.0/16"), role("10.2.0.0/16"), role("10.4.0.0/16"); a != "here" || b != "here" || c != "backup" {
		t.Errorf("roles %s %s %s", a, b, c)
	}
	// The mark stays whatever the role is: 10.2 is in use here, as a backup.
	marked := func(node int) string {
		var out []string
		for _, e := range m.Map().Nodes[node].Exports {
			if e.Backup {
				out = append(out, e.Prefix)
			}
		}
		return strings.Join(out, " ")
	}
	if s := marked(0); s != "10.2.0.0/16 10.3.0.0/16 10.4.0.0/16 10.5.0.0/24" {
		t.Errorf("marked here: %s", s)
	}
	if s := marked(1) + "|" + marked(2); s != "|10.3.0.0/16 10.4.0.0/16" {
		t.Errorf("marked at the others: %s", s)
	}

	up["lat"] = false
	want("lat down", map[string]string{"10.4.0.0/16": "vpn", "10.1.0.0/16": "vpn"})
	if r := role("10.4.0.0/16"); r != "here" {
		t.Errorf("role while lat is down: %s", r)
	}
	up["lat"] = true
	want("lat is back, but holds", map[string]string{"10.4.0.0/16": "vpn"})
	m.amu.Lock()
	m.avail["lat"].upAt = time.Now().Add(-2 * time.Hour)
	m.amu.Unlock()
	want("back for the hold", map[string]string{"10.4.0.0/16": "lat"})
}

// A backup inside a larger network of this node is cut out of what the
// host's routes always take; a plain network inside a backup stays.
func TestHostNetworks(t *testing.T) {
	m := newManager(t, "TUNNEL_EXPORTS", "10.0.0.0/14, 10.2.0.0/16 backup, 10.2.7.0/24, 0.0.0.0/0")
	in := func(a string) bool {
		for _, p := range m.HostNetworks() {
			if p.Contains(netip.MustParseAddr(a)) {
				return true
			}
		}
		return false
	}
	for a, want := range map[string]bool{"10.0.0.1": true, "10.1.255.1": true, "10.2.0.1": false, "10.2.7.1": true, "10.2.8.1": false, "10.3.0.1": true, "1.1.1.1": false} {
		if in(a) != want {
			t.Errorf("%s: %v, want %v (%v)", a, in(a), want, m.HostNetworks())
		}
	}
}
