package tunnels

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"vpngw/internal/mesh"
	"vpngw/internal/store"
)

// natLab is three nodes: vpn (the ingress: pool 10.240.0.0/20, its LAN
// 10.1.0.0/16, routed hosts 10.50.0.0/24), dc (10.210.0.0/24, lists the
// pool in ROUTED_SOURCES) and br (10.201.0.0/24 and the internet, lists
// nothing).
func natLab(t *testing.T, vpnKV, dcRouted []string) (*Manager, *Manager, *Manager) {
	t.Helper()
	routed := strings.Join(dcRouted, " ")
	vpn := newManager(t, append([]string{"NODE_NAME", "vpn", "VPN_POOLS", "10.240.0.0/20", "TUNNEL_EXPORTS",
		"10.1.0.0/16, 10.50.0.0/24 transit"}, vpnKV...)...)
	dc := newManager(t, "NODE_NAME", "dc", "TUNNEL_ADDRESS", "10.255.250.2", "TUNNEL_EXPORTS", "10.210.0.0/24", "ROUTED_SOURCES", routed)
	br := newManager(t, "NODE_NAME", "br", "TUNNEL_ADDRESS", "10.255.250.3", "TUNNEL_EXPORTS", "10.201.0.0/24 0.0.0.0/0")
	vpnRec := mesh.NodeStatus{Name: "vpn", Key: "kvpn", Addr: netip.MustParseAddr("10.255.250.1"), Reachable: true,
		Exports: []netip.Prefix{pfx("10.1.0.0/16")}, Sources: mesh.Sources{Pools: []netip.Prefix{pfx("10.240.0.0/20")}, Transit: []netip.Prefix{pfx("10.50.0.0/24")}}}
	dcRec := mesh.NodeStatus{Name: "dc", Key: "kdc", Addr: netip.MustParseAddr("10.255.250.2"), Reachable: true, Hops: 1, Path: []string{"dc"},
		Exports: []netip.Prefix{pfx("10.210.0.0/24")}, Sources: mesh.Sources{Routed: dc.Cfg.RoutedSources()}}
	brRec := mesh.NodeStatus{Name: "br", Key: "kbr", Addr: netip.MustParseAddr("10.255.250.3"), Reachable: true, Hops: 1, Path: []string{"br"}, Exit: true,
		Exports: []netip.Prefix{pfx("10.201.0.0/24"), pfx("0.0.0.0/0")}}
	view := func(self string, ifaces map[string]string) func() []mesh.NodeStatus {
		return func() []mesh.NodeStatus {
			var out []mesh.NodeStatus
			for _, n := range []mesh.NodeStatus{vpnRec, dcRec, brRec} {
				n.Self = n.Name == self
				if !n.Self {
					n.Iface = ifaces[n.Name]
				}
				if n.Self {
					out = append([]mesh.NodeStatus{n}, out...)
				} else {
					out = append(out, n)
				}
			}
			return out
		}
	}
	vpn.nodes = view("vpn", map[string]string{"dc": "gp-dc", "br": "gp-br"})
	dc.nodes = view("dc", map[string]string{"vpn": "gp-vpn", "br": "gp-br"})
	br.nodes = view("br", map[string]string{"vpn": "gp-vpn", "dc": "gp-dc"})
	vpn.HostSource = func(dst netip.Addr) (string, netip.Addr) {
		switch {
		case pfx("10.1.0.0/16").Contains(dst):
			return "eth1", netip.MustParseAddr("10.1.0.1")
		case pfx("10.210.0.0/24").Contains(dst):
			return "gp-dc", netip.MustParseAddr("10.255.250.1")
		case pfx("10.201.0.0/24").Contains(dst):
			return "gp-br", netip.MustParseAddr("10.255.250.1")
		}
		return "eth0", netip.MustParseAddr("192.0.2.1")
	}
	vpn.HostRoute = func(dst netip.Addr) RouteInfo {
		dev, _ := vpn.HostSource(dst)
		return RouteInfo{Prefix: "default", Dev: dev}
	}
	dc.HostSource = func(dst netip.Addr) (string, netip.Addr) {
		if dst == netip.MustParseAddr("10.210.0.1") {
			return "lo", dst // its own address
		}
		if pfx("10.210.0.0/24").Contains(dst) {
			return "eth1", netip.MustParseAddr("10.210.0.1")
		}
		return "eth0", netip.MustParseAddr("192.0.2.2")
	}
	dc.HostRoute = func(dst netip.Addr) RouteInfo {
		if pfx("10.210.0.0/24").Contains(dst) {
			return RouteInfo{Prefix: "10.210.0.0/24", Dev: "eth1"}
		}
		return RouteInfo{Prefix: "default", Dev: "eth0"}
	}
	br.HostSource = func(dst netip.Addr) (string, netip.Addr) {
		if pfx("10.201.0.0/24").Contains(dst) {
			return "eth1", netip.MustParseAddr("10.201.0.1")
		}
		return "eth0", netip.MustParseAddr("192.0.2.3")
	}
	peers := map[string]*Manager{"kvpn": vpn, "kdc": dc, "kbr": br}
	vpn.testPeers, dc.testPeers, br.testPeers = peers, peers, peers
	return vpn, dc, br
}

func natTrace(t *testing.T, m *Manager, q TraceQuery) Trace {
	t.Helper()
	tr, err := m.Trace(context.Background(), "kvpn", q)
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

// chain tells a line short: "kind@node>to ..." then "= addr".
func chain(s SeenAs) string {
	var parts []string
	for _, c := range s.Chain {
		parts = append(parts, c.Kind+"@"+c.Node+">"+c.To)
	}
	return s.Source + ": " + strings.Join(parts, " ") + " = " + s.Addr
}

func seenLines(tr Trace) string {
	var out []string
	for _, s := range tr.SeenAs {
		out = append(out, chain(s))
	}
	return strings.Join(out, " | ")
}

func TestSeenRoutedAtExit(t *testing.T) {
	vpn, _, _ := natLab(t, nil, []string{"10.240.0.0/20"})
	tr := natTrace(t, vpn, TraceQuery{Dst: "10.210.0.10"})
	want := "10.240.0.0/20: routed@vpn>10.240.0.0/20 routed@dc>10.240.0.0/20 = 10.240.0.0/20"
	if got := seenLines(tr); got != want {
		t.Fatalf("seen %q, want %q", got, want)
	}
	s := tr.SeenAs[0]
	if !s.Routed || !s.Done || s.NoReturn || s.LAN != "10.240.0.0/20 via 10.210.0.1 (dc's address on eth1)" {
		t.Errorf("line %+v", s)
	}
}

func TestSeenPartlyListed(t *testing.T) {
	vpn, _, _ := natLab(t, nil, []string{"10.240.0.0/21"})
	tr := natTrace(t, vpn, TraceQuery{Dst: "10.210.0.10"})
	want := "10.240.0.0/21: routed@vpn>10.240.0.0/21 routed@dc>10.240.0.0/21 = 10.240.0.0/21 | " +
		"10.240.8.0/21: overlay@vpn>10.255.250.1 masquerade@dc>10.210.0.1 = 10.210.0.1"
	if got := seenLines(tr); got != want {
		t.Fatalf("seen %q, want %q", got, want)
	}
}

func TestSeenNotListed(t *testing.T) {
	vpn, _, _ := natLab(t, nil, nil)
	tr := natTrace(t, vpn, TraceQuery{Dst: "10.201.0.10"})
	want := "10.240.0.0/20: overlay@vpn>10.255.250.1 masquerade@br>10.201.0.1 = 10.201.0.1"
	if got := seenLines(tr); got != want {
		t.Fatalf("seen %q, want %q", got, want)
	}
	if tr.SeenAs[0].Routed || tr.SeenAs[0].Chain[1].Dev != "eth1" {
		t.Errorf("line %+v", tr.SeenAs[0])
	}
}

// viaBR gives vpn the login "u", whose internet leaves through br.
func viaBR(vpn *Manager) {
	vpn.LoginSubject = func(string) (Subject, error) {
		return Subject{Label: "u", Gateway: "br", Sources: PoolSources(vpn.Cfg, netip.Prefix{})}, nil
	}
}

func TestSeenInternet(t *testing.T) {
	vpn, _, _ := natLab(t, nil, []string{"10.240.0.0/20"})
	viaBR(vpn)
	tr := natTrace(t, vpn, TraceQuery{Dst: "8.8.8.8", Login: "u"})
	want := "10.240.0.0/20: overlay@vpn>10.255.250.1 masquerade@br>192.0.2.3 = 192.0.2.3"
	if got := seenLines(tr); got != want {
		t.Fatalf("seen %q, want %q", got, want)
	}
	if !strings.Contains(tr.SeenAs[0].Note, "upstream router") {
		t.Errorf("note %q", tr.SeenAs[0].Note)
	}
}

func TestSeenOwnLAN(t *testing.T) {
	vpn, _, _ := natLab(t, nil, nil)
	tr := natTrace(t, vpn, TraceQuery{Dst: "10.1.0.5"})
	if got, want := seenLines(tr), "10.240.0.0/20: masquerade@vpn>10.1.0.1 = 10.1.0.1"; got != want {
		t.Fatalf("seen %q, want %q", got, want)
	}
	vpn, _, _ = natLab(t, []string{"ROUTED_SOURCES", "10.240.0.0/20"}, nil)
	tr = natTrace(t, vpn, TraceQuery{Dst: "10.1.0.5"})
	if got, want := seenLines(tr), "10.240.0.0/20: routed@vpn>10.240.0.0/20 = 10.240.0.0/20"; got != want {
		t.Fatalf("seen %q, want %q", got, want)
	}
	if s := tr.SeenAs[0]; !s.Routed || s.NoReturn || s.LAN != "10.240.0.0/20 via 10.1.0.1 (vpn's address on eth1)" {
		t.Errorf("line %+v", s)
	}
}

func TestSeenRoutedHost(t *testing.T) {
	// To the internet through br (transit via br): NAT into the mesh, br
	// masquerades.
	vpn, _, _ := natLab(t, []string{"TUNNEL_EXPORTS", "10.1.0.0/16, 10.50.0.0/24 transit via br"}, nil)
	tr := natTrace(t, vpn, TraceQuery{Dst: "8.8.8.8", Host: "10.50.0.7"})
	if got, want := seenLines(tr), "10.50.0.7: overlay@vpn>10.255.250.1 masquerade@br>192.0.2.3 = 192.0.2.3"; got != want {
		t.Fatalf("seen %q, want %q", got, want)
	}
	// Through its own host: vpngw does not translate it.
	vpn, _, _ = natLab(t, []string{"TUNNEL_EXPORTS", "10.1.0.0/16, 10.50.0.0/24 transit via vpn"}, nil)
	tr = natTrace(t, vpn, TraceQuery{Dst: "8.8.8.8", Host: "10.50.0.7"})
	if got, want := seenLines(tr), "10.50.0.7: none@vpn>10.50.0.7 = 10.50.0.7"; got != want {
		t.Fatalf("seen %q, want %q (%s)", got, want, strings.Join(tr.Steps, " "))
	}
	if !strings.Contains(tr.SeenAs[0].Note, "must translate") {
		t.Errorf("note %q", tr.SeenAs[0].Note)
	}
}

func TestSeenDomainProxy(t *testing.T) {
	vpn, _, _ := natLab(t, nil, nil)
	got := vpn.ingressSeen(Source{Prefix: pfx("10.240.0.9/32"), Live: true}, netip.MustParseAddr("10.1.0.5"), "vpn", true, false)
	if len(got) != 1 || chain(got[0]) != "10.240.0.9: dnat@vpn>10.1.0.5 masquerade@vpn>10.1.0.1 = 10.1.0.1" {
		t.Fatalf("seen %+v", got)
	}
}

func TestSeenNodeAddress(t *testing.T) {
	vpn, _, _ := natLab(t, nil, nil)
	tr := natTrace(t, vpn, TraceQuery{Dst: "10.255.250.2"})
	if got, want := seenLines(tr), "10.240.0.0/20: overlay@vpn>10.255.250.1 = 10.255.250.1"; got != want {
		t.Fatalf("seen %q, want %q", got, want)
	}
}

func TestSeenNoReturnRoute(t *testing.T) {
	// dc lists a range no node announces as it arrives: kept, but routed
	// back nowhere.
	_, dc, _ := natLab(t, nil, []string{"10.240.0.0/20"})
	d := dc.deliverSource(pfx("10.240.0.0/20"), netip.MustParseAddr("10.210.0.10"), "br", false)
	if !d.Kept || !d.NoReturn {
		t.Errorf("delivery %+v", d)
	}
	if d = dc.deliverSource(pfx("10.240.0.0/20"), netip.MustParseAddr("10.210.0.10"), "vpn", false); !d.Kept || d.NoReturn {
		t.Errorf("delivery %+v", d)
	}
}

func TestSeenWays(t *testing.T) {
	vpn, _, _ := natLab(t, nil, []string{"10.240.0.0/20"})
	viaBR(vpn)
	tr := natTrace(t, vpn, TraceQuery{Login: "u"})
	if tr.Ways == nil {
		t.Fatal("no ways")
	}
	got := map[string]string{}
	for _, r := range tr.Ways.Routes {
		var lines []string
		for _, s := range r.Seen {
			lines = append(lines, chain(s))
		}
		got[r.Prefix] = strings.Join(lines, " | ")
	}
	for prefix, want := range map[string]string{
		"10.210.0.0/24": "10.240.0.0/20: routed@vpn>10.240.0.0/20 routed@dc>10.240.0.0/20 = 10.240.0.0/20",
		"10.201.0.0/24": "10.240.0.0/20: overlay@vpn>10.255.250.1 masquerade@br> = ",
		"0.0.0.0/0":     "10.240.0.0/20: overlay@vpn>10.255.250.1 masquerade@br> = ",
	} {
		if got[prefix] != want {
			t.Errorf("%s: %q, want %q", prefix, got[prefix], want)
		}
	}
}

func TestPoolSources(t *testing.T) {
	m := newManager(t, "VPN_POOLS", "anyconnect=10.250.0.0/24 10.250.3.0/24, openvpn=10.250.1.0/24, ikev2=10.250.2.0/24", "ENABLE_IKEV2", "false")
	var got []string
	for _, s := range PoolSources(m.Cfg, netip.Prefix{}) {
		got = append(got, s.Proto+"="+s.String())
	}
	if strings.Join(got, " ") != "anyconnect=10.250.0.0/24 anyconnect=10.250.3.0/24 openvpn=10.250.1.0/24" {
		t.Errorf("sources %v", got)
	}
	if s := PoolSources(m.Cfg, pfx("10.9.0.0/24")); len(s) != 1 || s[0].String() != "10.9.0.0/24" || s[0].Proto != "" {
		t.Errorf("group sources %v", s)
	}
	m = newManager(t, "VPN_POOLS", "10.240.0.0/20")
	if s := PoolSources(m.Cfg, netip.Prefix{}); len(s) != 1 || s[0].Proto != "" {
		t.Errorf("one pool %v", s)
	}
}

func TestExportSeenAsked(t *testing.T) {
	vpn, _, _ := natLab(t, nil, []string{"10.240.0.0/20"})
	vpn.Pools = func() []netip.Prefix { return []netip.Prefix{pfx("10.240.0.0/20")} }
	infos := vpn.NAT(context.Background())
	by := map[string]*NATInfo{}
	for i := range infos {
		if infos[i].Error != "" {
			t.Fatalf("%s: %s", infos[i].Node, infos[i].Error)
		}
		by[infos[i].Node] = &infos[i]
	}
	for _, x := range by["dc"].Exports {
		for _, sd := range x.Sources {
			if sd.Kept && sd.LAN != "10.240.0.0/20 via 10.210.0.1 (dc's address on eth1)" {
				t.Errorf("dc's LAN route for its own address: %q", sd.LAN)
			}
		}
	}
	if got := by["dc"].Routed; len(got) != 1 || got[0] != "10.240.0.0/20" {
		t.Errorf("dc routed %v", got)
	}
	if r := by["dc"].Returns; len(r) != 1 || r[0].Node != "vpn" || r[0].Dev != "gp-vpn" {
		t.Errorf("dc returns %+v", r)
	}
	lines := func(ss []SeenAs) string {
		var out []string
		for _, s := range ss {
			out = append(out, chain(s))
		}
		return strings.Join(out, " | ")
	}
	nodes := map[string]mesh.NodeStatus{}
	for _, n := range vpn.Nodes() {
		nodes[n.Name] = n
	}
	for _, c := range []struct{ node, prefix, want string }{
		{"dc", "10.210.0.0/24", "10.240.0.0/20: routed@vpn>10.240.0.0/20 routed@dc>10.240.0.0/20 = 10.240.0.0/20 | " +
			"10.50.0.0/24: overlay@vpn>10.255.250.1 masquerade@dc>10.210.0.1 = 10.210.0.1"},
		{"br", "0.0.0.0/0", "10.240.0.0/20: overlay@vpn>10.255.250.1 masquerade@br>192.0.2.3 = 192.0.2.3 | " +
			"10.50.0.0/24: overlay@vpn>10.255.250.1 masquerade@br>192.0.2.3 = 192.0.2.3"},
		{"vpn", "10.1.0.0/16", "10.240.0.0/20: masquerade@vpn>10.1.0.1 = 10.1.0.1 | 10.50.0.0/24: none@vpn>10.50.0.0/24 = 10.50.0.0/24"},
	} {
		if got := lines(vpn.ExportSeen(nodes[c.node], pfx(c.prefix), by[c.node])); got != c.want {
			t.Errorf("%s %s: %q, want %q", c.node, c.prefix, got, c.want)
		}
	}
	// From the records only: the masquerade address is not known.
	if got := lines(vpn.ExportSeen(nodes["br"], pfx("10.201.0.0/24"), nil)); !strings.Contains(got, "masquerade@br> = ") {
		t.Errorf("records: %q", got)
	}
}

func TestReturnProblems(t *testing.T) {
	vpn, _, _ := natLab(t, nil, []string{"10.240.0.0/20"})
	vpn.Pools = func() []netip.Prefix { return []netip.Prefix{pfx("10.240.0.0/20")} }
	if p := vpn.ReturnProblems(); len(p) != 0 {
		t.Errorf("problems %v", p)
	}
	nodes := vpn.nodes
	vpn.nodes = func() []mesh.NodeStatus {
		ns := nodes()
		for i := range ns {
			if ns[i].Name == "br" {
				ns[i].Sources.Pools = []netip.Prefix{pfx("10.240.8.0/24")}
			}
		}
		return ns
	}
	if p := vpn.ReturnProblems(); len(p) != 1 || !strings.Contains(p[0], "dc keeps 10.240.0.0/20") || !strings.Contains(p[0], "br announces") {
		t.Errorf("problems %v", p)
	}
}

// A user's traffic is kept by the node their sessions ran on; any node
// finds it, summed per node.
func TestUserTrafficAcrossNodes(t *testing.T) {
	vpn, dc, br := natLab(t, nil, nil)
	for _, m := range []*Manager{dc, br} {
		u := &store.User{Sub: "sub-alice", Username: "alice", Status: store.StatusActive, CreatedAt: time.Now(), UpdatedAt: time.Now()}
		if err := m.Store.SaveUser(u); err != nil {
			t.Fatal(err)
		}
		u, _ = m.Store.UserByUsername("alice")
		if err := m.Store.AddTraffic(u.ID, time.Now().Add(-time.Minute), 10, 20); err != nil {
			t.Fatal(err)
		}
	}
	got, errs := vpn.UserTraffic(context.Background(), "alice")
	if len(errs) != 0 || len(got) != 2 || got[0].Node != "br" || got[1].Node != "dc" {
		t.Fatalf("nodes %+v, errors %v", got, errs)
	}
	if last := got[1].Minutes[len(got[1].Minutes)-1]; last.In != 10 || last.Out != 20 {
		t.Fatalf("dc's last minute: %+v", last)
	}
	if none, _ := vpn.UserTraffic(context.Background(), "bob"); len(none) != 0 {
		t.Fatalf("nobody: %+v", none)
	}
}
