package tunnels

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"vpngw/internal/mesh"
)

func traceManager(t *testing.T, kv ...string) *Manager {
	m := newManager(t, append([]string{"TUNNEL_EXPORTS", "10.1.0.0/16 10.50.0.0/24 transit 0.0.0.0/0"}, kv...)...)
	m.nodes = func() []mesh.NodeStatus {
		return []mesh.NodeStatus{
			{Name: "vpn", Key: m.PublicKey(), Self: true, Reachable: true, Exports: []netip.Prefix{pfx("10.1.0.0/16"), pfx("0.0.0.0/0")}},
			{Name: "SITE1", Key: "k1", Iface: "gp-site1", Reachable: true, Hops: 1, Cost: 10, Path: []string{"SITE1"}, Exit: true,
				Exports: []netip.Prefix{pfx("10.201.0.0/24"), pfx("10.90.0.0/24"), pfx("0.0.0.0/0")}, Backup: []netip.Prefix{pfx("10.90.0.0/24")}},
			{Name: "SITE2", Key: "k2", Iface: "gp-site2", Reachable: true, Hops: 2, Cost: 30, Path: []string{"SITE1", "SITE2"},
				Exports: []netip.Prefix{pfx("10.90.0.0/24")}},
			{Name: "SITE3", Key: "k3", Iface: "gp-site3", Reachable: true, Hops: 1, Cost: 10, Path: []string{"SITE3"},
				Exports: []netip.Prefix{pfx("10.77.0.0/16")}},
			{Name: "SITE4", Key: "k4", Iface: "gp-site4", Reachable: true, Hops: 1, Cost: 20, Path: []string{"SITE4"},
				Exports: []netip.Prefix{pfx("10.77.0.0/16")}},
			{Name: "SITE5", Key: "k5", Iface: "gp-site5", Reachable: true, Hops: 1, Cost: 30, Path: []string{"SITE5"},
				Exports: []netip.Prefix{pfx("10.77.0.0/16")}},
		}
	}
	m.HostRoute = func(dst netip.Addr) RouteInfo {
		if pfx("203.0.113.0/24").Contains(dst) {
			return RouteInfo{Prefix: "203.0.113.0/24", Dev: "eth1", Via: "192.0.2.9"}
		}
		return RouteInfo{Prefix: "default", Dev: "eth0", Via: "192.0.2.1"}
	}
	m.Logins = func() []string { return []string{"alice@dc"} }
	m.LoginSubject = func(login string) (Subject, error) {
		if login != "alice@dc" {
			return Subject{}, fmt.Errorf("no user %s", login)
		}
		return Subject{Label: login, Gateway: "SITE1", GatewayFrom: "group dc",
			Allow: []netip.Prefix{pfx("10.77.0.0/16"), pfx("10.90.0.0/24"), pfx("128.0.0.0/1")}}, nil
	}
	return m
}

func trace(t *testing.T, m *Manager, q TraceQuery) Trace {
	t.Helper()
	tr, err := m.Trace(context.Background(), m.PublicKey(), q)
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

func roles(tr Trace) string {
	var s []string
	for _, e := range tr.Exits {
		s = append(s, e.Node+"="+e.Role)
	}
	return strings.Join(s, ",")
}

func TestTraceBackup(t *testing.T) {
	m := traceManager(t)
	tr := trace(t, m, TraceQuery{Dst: "10.90.0.5"})
	if tr.Kind != "mesh" || tr.Prefix != "10.90.0.0/24" || tr.Exit != "SITE2" || tr.Gateway != "" || tr.Access != "" {
		t.Errorf("trace %+v", tr)
	}
	if roles(tr) != "SITE2=in use,SITE1=backup" || strings.Join(tr.Exits[0].Path, ",") != "SITE1,SITE2" {
		t.Errorf("exits %+v", tr.Exits)
	}
	if len(tr.Delivery) != 1 || tr.Delivery[0].Node != "SITE2" {
		t.Errorf("delivery %+v", tr.Delivery)
	}
	if !strings.Contains(strings.Join(tr.Steps, " "), "SITE1 → SITE2") {
		t.Errorf("steps %q", tr.Steps)
	}
}

func TestTraceNearest(t *testing.T) {
	m := traceManager(t)
	tr := trace(t, m, TraceQuery{Dst: "10.77.1.1"})
	if tr.Exit != "SITE3" || roles(tr) != "SITE3=in use,SITE4=backup,SITE5=backup" || len(tr.Delivery) != 1 {
		t.Errorf("nearest %+v", tr)
	}
	// A routed host: the same.
	tr = trace(t, m, TraceQuery{Dst: "10.77.1.1", Host: "10.50.0.7"})
	if tr.Exit != "SITE3" {
		t.Errorf("routed host %+v", tr)
	}
	if _, err := m.Trace(context.Background(), m.PublicKey(), TraceQuery{Dst: "10.77.1.1", Host: "10.60.0.7"}); err == nil {
		t.Error("a host that is not routed here")
	}
}

func TestTraceLogin(t *testing.T) {
	m := traceManager(t)
	tr := trace(t, m, TraceQuery{Dst: "10.77.1.1", Login: "alice@dc"})
	if tr.Exit != "SITE3" || tr.Gateway != "" || tr.Access != "allowed" || tr.Network != "10.77.0.0/16" {
		t.Errorf("login %+v", tr)
	}
	tr = trace(t, m, TraceQuery{Dst: "10.201.0.10", Login: "alice@dc"})
	if tr.Access != "blocked" || tr.Exit != "SITE1" {
		t.Errorf("blocked %+v", tr)
	}
	// The group's internet exit, unless the host has a route of its own.
	tr = trace(t, m, TraceQuery{Dst: "8.8.8.8", Login: "alice@dc"})
	if tr.Kind != "internet" || tr.Exit != "SITE1" || tr.Prefix != "0.0.0.0/0" || tr.Gateway != "SITE1" || tr.GatewayFrom != "group dc" {
		t.Errorf("internet %+v", tr)
	}
	tr = trace(t, m, TraceQuery{Dst: "203.0.113.5", Login: "alice@dc"})
	if tr.Kind != "host" || tr.Host == nil || tr.Host.Prefix != "203.0.113.0/24" || roles(tr) != "SITE1=bypassed" || len(tr.Delivery) != 0 {
		t.Errorf("host route wins %+v", tr)
	}
	if _, err := m.Trace(context.Background(), "", TraceQuery{Dst: "8.8.8.8", Login: "bob"}); err == nil {
		t.Error("an unknown login")
	}
	// A vpnGateway naming nothing there is: the nearest internet exit in
	// another country, never this node; none: dropped.
	m.LoginSubject = func(string) (Subject, error) {
		return Subject{Label: "carol", Gateway: "LATPROXY"}, nil
	}
	tr = trace(t, m, TraceQuery{Dst: "8.8.8.8", Login: "carol"})
	if tr.Kind != "drop" || roles(tr) != "LATPROXY=down" || !strings.Contains(strings.Join(tr.Steps, " "), "LATPROXY is no node") {
		t.Errorf("no country known: %+v", tr)
	}
	m.countries = func() map[string]string { return map[string]string{"vpn": "RU", "site1": "LV"} }
	tr = trace(t, m, TraceQuery{Dst: "8.8.8.8", Login: "carol"})
	if tr.Kind != "internet" || !tr.Fallback || tr.Exit != "SITE1" || roles(tr) != "LATPROXY=down,SITE1=in use" {
		t.Errorf("fallback %+v", tr)
	}
}

func TestTraceHost(t *testing.T) {
	m := traceManager(t)
	for dst, prefix := range map[string]string{"1.1.1.1": "0.0.0.0/0", "10.1.2.3": "10.1.0.0/16", "192.168.5.5": "", "10.50.0.9": "10.50.0.0/24"} {
		tr := trace(t, m, TraceQuery{Dst: dst})
		if tr.Kind != "host" || tr.Exit != "vpn" || tr.Host == nil || tr.Host.Dev != "eth0" || tr.Prefix != prefix || len(tr.Delivery) != 0 {
			t.Errorf("%s: %+v", dst, tr)
		}
	}
	tr := trace(t, m, TraceQuery{Dst: "10.90.0.0/24"})
	if tr.Dst != "10.90.0.1" {
		t.Errorf("a network: its first address, %+v", tr)
	}
	for _, bad := range []string{"::1", "*.example.com", "no name"} {
		if _, err := m.Trace(context.Background(), m.PublicKey(), TraceQuery{Dst: bad}); err == nil {
			t.Errorf("%q traced", bad)
		}
	}
}

func TestTraceWays(t *testing.T) {
	m := traceManager(t)
	tr := trace(t, m, TraceQuery{Login: "alice@dc"})
	if tr.Ways == nil || tr.Dst != "" {
		t.Fatalf("ways %+v", tr)
	}
	rs := routesByPrefix(*tr.Ways)
	if r := rs["10.77.0.0/16"]; r.Exit != "SITE3" {
		t.Errorf("ways %+v", tr.Ways.Routes)
	}
	s, err := m.Subjects(context.Background(), m.PublicKey())
	if err != nil || s.Node != "vpn" || strings.Join(s.Logins, ",") != "alice@dc" || strings.Join(s.Sources, ",") != "10.50.0.0/24" {
		t.Errorf("subjects %+v %v", s, err)
	}
}

func TestDeliver(t *testing.T) {
	m := traceManager(t)
	for dst, want := range map[string]string{"10.1.2.3": "10.1.0.0/16", "8.8.8.8": "0.0.0.0/0", "192.168.1.1": "", "10.9.9.9": ""} {
		d, err := m.localDeliver(deliverQuery{Dst: dst, From: "SITE1"})
		if err != nil || d.Export != want || d.Accepts != (want != "") || d.Route.Dev != "eth0" {
			t.Errorf("%s: %+v %v", dst, d, err)
		}
		if want == "" && d.Reason == "" {
			t.Errorf("%s: no reason", dst)
		}
	}
	if d, _ := m.localDeliver(deliverQuery{Dst: "192.168.1.1", From: "vpn"}); !d.Accepts {
		t.Errorf("its own clients: %+v", d)
	}
	if d, _ := m.localDeliver(deliverQuery{Dst: "10.1.2.3", From: "SITE1"}); !d.Accepts {
		t.Errorf("another node: %+v", d)
	}
}

func TestTraceWaiting(t *testing.T) {
	m := traceManager(t)
	all, down := m.nodes, false
	m.nodes = func() []mesh.NodeStatus {
		ns := all()
		if down {
			ns[3].Reachable = false // SITE3
		}
		return ns
	}
	m.Planner()
	down = true
	m.Planner()
	down = false // back: held off for the failback hold
	tr := trace(t, m, TraceQuery{Dst: "10.77.1.1"})
	steps := strings.Join(tr.Steps, " ")
	if tr.Exit != "SITE4" || roles(tr) != "SITE3=waiting,SITE4=in use,SITE5=backup" || !strings.Contains(steps, "SITE3 came back") {
		t.Errorf("waiting %+v", tr)
	}
}
