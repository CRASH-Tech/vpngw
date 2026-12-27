package firewall

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

// fakePlanner routes 10.6.0.0/16 into gp-dc1 for everyone; the gateway
// names the internet exit: "" the host, "dc1"/"lat"/"nl" a node, "wan2" an
// interface, "down" a node that is down; "a,b" a, or b while a is down.
type fakePlanner struct{ down map[string]bool }

func (f fakePlanner) Routes(gateway string) []Route {
	pfx := netip.MustParsePrefix
	out := []Route{{Prefix: pfx("10.6.0.0/16"), Dev: "gp-dc1", Tunnel: true, Node: "dc1"}}
	exit := gateway
	if a, b, ok := strings.Cut(gateway, ","); ok {
		exit = a
		if f.down[a] {
			exit = b
		}
	}
	switch {
	case exit == "":
		out = append(out, Route{Prefix: pfx("0.0.0.0/0"), Host: true})
	case exit == "wan2":
		out = append(out, Route{Prefix: pfx("0.0.0.0/0"), Dev: "wan2"})
	case exit == "down" || f.down[exit]:
		out = append(out, Route{Prefix: pfx("0.0.0.0/0"), Drop: true, Node: exit})
	default:
		out = append(out, Route{Prefix: pfx("0.0.0.0/0"), Dev: "gp-" + exit, Tunnel: true, Node: exit})
	}
	return out
}

func newFW(t *testing.T, pl *fakePlanner, opt Options) *Manager {
	t.Helper()
	opt.Pools = []netip.Prefix{netip.MustParsePrefix("10.250.0.0/20")}
	opt.DryRun = true
	if pl != nil {
		opt.Planner = func() Planner { return *pl }
	}
	m := New(opt)
	if err := m.Init(); err != nil {
		t.Fatal(err)
	}
	return m
}

func logSince(m *Manager, n int) string { return strings.Join(m.Log[n:], "\n") }

func TestScripts(t *testing.T) {
	m := newFW(t, &fakePlanner{}, Options{})
	base := m.Log[0]
	for _, want := range []string{"delete table inet vpngw", "ip saddr @pools ip saddr vmap @sess", "ip saddr @pools counter name dropped drop",
		"c2c_dropped drop", `ip saddr @pools ip daddr != @pools oifname != "gp-*" counter masquerade`,
		"ip saddr @pools tcp flags & (syn|rst) == syn tcp option maxseg size > 1240 tcp option maxseg size set 1240",
		"ip daddr @pools tcp flags & (syn|rst) == syn tcp option maxseg size > 1240 tcp option maxseg size set 1240"} {
		if !strings.Contains(base, want) {
			t.Errorf("base script lacks %q:\n%s", want, base)
		}
	}
	s := Session{IP: netip.MustParseAddr("10.250.0.2"), Profile: "rp-abc", Allow: []netip.Prefix{netip.MustParsePrefix("10.4.0.0/16")}, Gateway: "wan2"}
	if err := m.AddSession(s); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(m.Log, "\n")
	for _, want := range []string{"add set inet vpngw a_abc", "add element inet vpngw a_abc { 10.4.0.0/16 }", "10.250.0.2 : jump p_abc",
		"sessmark { 10.250.0.2 : 0x76670001 }", "rule add priority 15011 fwmark 0x76670001 lookup 15101",
		"rule add priority 15251 fwmark 0x76670001 lookup 15301", "route replace default dev wan2 table 15301",
		"priority 15250 fwmark 0x76670000/0xffff0000 lookup main suppress_prefixlength 0",
		"route replace 10.6.0.0/16 dev gp-dc1 table 15101"} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in:\n%s", want, all)
		}
	}
	// A second session with the same profile and exits reuses everything.
	n := len(m.Log)
	_ = m.AddSession(Session{IP: netip.MustParseAddr("10.250.0.3"), Profile: "rp-abc", Allow: s.Allow, Gateway: "wan2"})
	if l := logSince(m, n); strings.Contains(l, "add set") || strings.Contains(l, "rule add") {
		t.Errorf("profile set and route set must be created once:\n%s", l)
	}
	if err := m.RemoveSession(s.IP); err != nil {
		t.Fatal(err)
	}
	_ = m.RemoveSession(netip.MustParseAddr("10.250.0.3"))
	all = logSince(m, n)
	for _, want := range []string{"delete chain inet vpngw p_abc", "rule del priority 15011", "route flush table 15301"} {
		if !strings.Contains(all, want) {
			t.Errorf("unused profile and route set must be removed (%q):\n%s", want, all)
		}
	}
}

func TestTunnelExit(t *testing.T) {
	m := newFW(t, &fakePlanner{}, Options{})
	_ = m.AddSession(Session{IP: netip.MustParseAddr("10.250.0.9"), Profile: "rp-x", Allow: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, Gateway: "dc1"})
	all := strings.Join(m.Log, "\n")
	if !strings.Contains(all, "route replace default dev gp-dc1 table 15301") {
		t.Fatalf("tunnel exit route missing:\n%s", all)
	}
	if !strings.Contains(all, `ip saddr @pools ip daddr != @pools oifname != "gp-*" counter masquerade`) {
		t.Fatal("tunnel interfaces must not be masqueraded by nftables (the mesh node NATs them)")
	}
	// The host as exit: no default route of the set, the host's.
	n := len(m.Log)
	_ = m.AddSession(Session{IP: netip.MustParseAddr("10.250.0.10"), Profile: "rp-x", Allow: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}})
	if l := logSince(m, n); !strings.Contains(l, "10.6.0.0/16 dev gp-dc1 table 15102") || strings.Contains(l, "default") {
		t.Fatalf("the host's internet:\n%s", l)
	}
	// An exit that is down: dropped, not the host's default gateway.
	n = len(m.Log)
	_ = m.AddSession(Session{IP: netip.MustParseAddr("10.250.0.11"), Profile: "rp-x", Allow: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, Gateway: "down"})
	if l := logSince(m, n); !strings.Contains(l, "route replace unreachable default table 15303") {
		t.Fatalf("exit down:\n%s", l)
	}
}

func TestFailover(t *testing.T) {
	pl := &fakePlanner{down: map[string]bool{}}
	m := newFW(t, pl, Options{})
	for i, gw := range []string{"lat", "nl", "lat", "nl"} {
		_ = m.AddSession(Session{IP: netip.AddrFrom4([4]byte{10, 250, 0, byte(10 + i)}), Profile: "rp-x", Allow: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, Gateway: gw})
	}
	if c := m.ExitClients()[netip.MustParsePrefix("0.0.0.0/0")]; c["lat"] != 2 || c["nl"] != 2 {
		t.Fatalf("exits: %v", c)
	}
	// nl goes down: its two clients move (the planner drops it), in one
	// transaction, after their new set is installed.
	pl.down["nl"] = true
	n := len(m.Log)
	m.Reconcile()
	l := logSince(m, n)
	if !strings.Contains(l, "delete element inet vpngw sessmark { 10.250.0.11 }") || !strings.Contains(l, "unreachable default") {
		t.Fatalf("failover:\n%s", l)
	}
	if strings.Contains(l, "sessmark { 10.250.0.10 }") {
		t.Fatal("lat's clients stay")
	}
	if m.Moves() != 2 {
		t.Fatalf("moves %d", m.Moves())
	}
	if ins, mv := strings.Index(l, "route replace unreachable default"), strings.Index(l, "delete element inet vpngw sessmark"); ins < 0 || mv < ins {
		t.Fatal("the new set must be installed before clients are moved to it")
	}
	// Back: nl's set is created again, the dropped one removed.
	pl.down["nl"] = false
	n = len(m.Log)
	m.Reconcile()
	if l := logSince(m, n); !strings.Contains(l, "route replace default dev gp-nl") || !strings.Contains(l, "route flush table") {
		t.Fatalf("failback:\n%s", l)
	}
	n = len(m.Log)
	m.Reconcile()
	if l := logSince(m, n); strings.Contains(l, "sessmark") || strings.Contains(l, "rule add") {
		t.Fatalf("nothing changed, nothing moves:\n%s", l)
	}
}

func TestTransit(t *testing.T) {
	m := newFW(t, &fakePlanner{}, Options{
		TransitSources: func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("192.168.10.0/24")} },
		TransitGateway: func() string { return "dc2" },
	})
	all := strings.Join(m.Log, "\n")
	for _, want := range []string{
		"ip saddr @transit_src jump transit_mark",
		"add element inet vpngw transit_src { 192.168.10.0/24 }",
		"flush chain inet vpngw transit_mark\nadd rule inet vpngw transit_mark meta mark set 0x76670001\n",
		"route replace 10.6.0.0/16 dev gp-dc1 table 15101", "route replace default dev gp-dc2 table 15301",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in:\n%s", want, all)
		}
	}
	if strings.Contains(all, "transit_mark ip daddr @domain_pool") {
		t.Error("no domain exit of their own: their domain connections keep the routed hosts' mark")
	}
}

func TestTransitDomains(t *testing.T) {
	m := newFW(t, &fakePlanner{}, Options{
		TransitSources:        func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("192.168.10.0/24")} },
		TransitGateway:        func() string { return "lat,nl" },
		TransitDomainsGateway: func() string { return "nl" },
		DomainPool:            netip.MustParsePrefix("198.18.0.0/24"),
	})
	all := strings.Join(m.Log, "\n")
	for _, want := range []string{"default dev gp-lat", "default dev gp-nl", "add rule inet vpngw transit_mark ip daddr @domain_pool meta mark set 0x"} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in:\n%s", want, all)
		}
	}
	if mark, exit := m.TransitDomainsMark(); exit != "nl" || mark == markBase {
		t.Errorf("domain exit of a routed host: %x %s", mark, exit)
	}
}

func TestSiteAllow(t *testing.T) {
	m := New(Options{Pools: []netip.Prefix{netip.MustParsePrefix("10.250.0.0/20")}, DryRun: true,
		Allowances: func() []Allowance {
			// Networks inside another one of the same site (and repeats)
			// must not reach the interval set: nft refuses overlaps.
			return []Allowance{{Dev: "gp-dc2", Prefix: netip.MustParsePrefix("10.6.0.0/16")}, {Dev: "gp-dc3", Prefix: netip.MustParsePrefix("10.7.0.0/16")},
				{Dev: "gp-dc3", Prefix: netip.MustParsePrefix("0.0.0.0/0")}, {Dev: "gp-dc2", Prefix: netip.MustParsePrefix("10.6.1.0/24")},
				{Dev: "gp-dc2", Prefix: netip.MustParsePrefix("10.6.0.0/16")}}
		},
	})
	_ = m.Init()
	all := strings.Join(m.Log, "\n")
	for _, want := range []string{
		`iifname "gp-*" ct state new iifname . ip daddr != @site_allow counter name tunnel_in_dropped drop`,
		`iifname "gp-*" ct state new ct mark set iifname map @tunmark`,
		"ct direction reply ct mark and 0xffff0000 == 0x76680000 meta mark set ct mark",
		`add element inet vpngw tunmark { "gp-dc2" : 0x76680001, "gp-dc3" : 0x76680002 }`,
		"rule add priority 15501 fwmark 0x76680001 lookup 15501", "route replace default dev gp-dc3 table 15502",
		`iifname "gp-*" oifname != "gp-*" iifname . ip daddr @site_allow counter masquerade`,
		`add element inet vpngw site_allow { "gp-dc2" . 10.6.0.0/16, "gp-dc3" . 0.0.0.0/0 }`,
	} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestLocalNetworks(t *testing.T) {
	m := New(Options{Pools: []netip.Prefix{netip.MustParsePrefix("10.250.0.0/20")}, DryRun: true,
		LocalNetworks: func() []netip.Prefix {
			return []netip.Prefix{netip.MustParsePrefix("10.4.0.0/16"), netip.MustParsePrefix("0.0.0.0/0")}
		},
	})
	_ = m.Init()
	all := strings.Join(m.Log, "\n")
	for _, want := range []string{
		"meta mark and 0xffff0000 == 0x76670000 ip daddr @host_nets meta mark set 0x76670000",
		"add element inet vpngw local_nets { 10.4.0.0/16 }",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in:\n%s", want, all)
		}
	}
	if strings.Contains(all, "local_nets { 0.0.0.0/0") || strings.Contains(all, ", 0.0.0.0/0 }") {
		t.Error("0.0.0.0/0 is never a local network")
	}
}

// A network marked backup goes by the client's route set, not the host's
// mark; its throw keeps it off the internet exit when this host takes it.
func TestHostNetworks(t *testing.T) {
	m := newFW(t, &fakePlanner{}, Options{
		LocalNetworks: func() []netip.Prefix {
			return []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16"), netip.MustParsePrefix("10.4.0.0/16")}
		},
		HostNetworks: func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")} },
	})
	_ = m.AddSession(Session{IP: netip.MustParseAddr("10.250.0.3"), Profile: "rp-x", Allow: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, Gateway: "lat"})
	all := strings.Join(m.Log, "\n")
	for _, want := range []string{
		"add element inet vpngw local_nets { 10.1.0.0/16, 10.4.0.0/16 }",
		"add element inet vpngw host_nets { 10.1.0.0/16 }",
		"route replace throw 10.4.0.0/16 table 15301",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in:\n%s", want, all)
		}
	}
	if got := m.HostNets(); len(got) != 1 || got[0] != netip.MustParsePrefix("10.1.0.0/16") {
		t.Errorf("host networks %v", got)
	}
}

// Routed sources keep their addresses towards this site's own networks
// (before any masquerade); other nodes' listed sources are routed into
// their interfaces in the main table, and taken away when they go.
func TestRoutedSources(t *testing.T) {
	routes := []Allowance{{Dev: "gp-vpn-test", Prefix: netip.MustParsePrefix("10.250.0.0/18")}, {Dev: "gp-vpn-test2", Prefix: netip.MustParsePrefix("10.221.0.0/24")}}
	m := New(Options{Pools: []netip.Prefix{netip.MustParsePrefix("10.242.0.0/20")}, DryRun: true,
		LocalNetworks: func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("10.210.0.0/24")} },
		RoutedSources: func() []netip.Prefix {
			return []netip.Prefix{netip.MustParsePrefix("10.250.0.0/16"), netip.MustParsePrefix("10.221.0.0/24")}
		},
		SourceRoutes: func() []Allowance { return routes },
	})
	_ = m.Init()
	all := strings.Join(m.Log, "\n")
	keep := `ip saddr @routed_src ip daddr @local_nets oifname != "gp-*" counter name routed_kept accept`
	masq := `ip saddr @pools ip daddr != @pools oifname != "gp-*" counter masquerade`
	for _, want := range []string{keep, masq, "add element inet vpngw routed_src { 10.250.0.0/16, 10.221.0.0/24 }",
		"route replace 10.221.0.0/24 dev gp-vpn-test2 metric 7667 proto 118", "route replace 10.250.0.0/18 dev gp-vpn-test metric 7667 proto 118"} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in:\n%s", want, all)
		}
	}
	if strings.Index(all, keep) > strings.Index(all, masq) {
		t.Error("routed sources must be accepted before they are masqueraded")
	}
	routes = routes[1:]
	n := len(m.Log)
	m.Reconcile()
	if l := logSince(m, n); !strings.Contains(l, "route del 10.250.0.0/18 metric 7667 proto 118") {
		t.Errorf("a route no longer wanted must go:\n%s", l)
	}
	if got := m.SourceRoutes(); len(got) != 1 || got[netip.MustParsePrefix("10.221.0.0/24")] != "gp-vpn-test2" {
		t.Errorf("installed: %v", got)
	}
}

func TestBypass(t *testing.T) {
	m := newFW(t, &fakePlanner{}, Options{})
	if !strings.Contains(m.Log[0], "ip saddr . ip daddr @bypass ct mark set 0x76690000") ||
		!strings.Contains(m.Log[0], "ct mark 0x76690000 counter name bypassed meta mark set 0x76670000") {
		t.Fatalf("base script:\n%s", m.Log[0])
	}
	c, a := netip.MustParseAddr("10.250.0.2"), netip.MustParseAddr("77.88.55.88")
	if err := m.Bypass(c, a, 5*time.Minute); err == nil {
		t.Fatal("no session, no bypass")
	}
	s := Session{IP: c, Profile: "rp-abc", Allow: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, Gateway: "wan2"}
	_ = m.AddSession(s)
	n := len(m.Log)
	if err := m.Bypass(c, a, 5*time.Minute); err != nil {
		t.Fatal(err)
	}
	_ = m.Bypass(c, a, 5*time.Minute) // still fresh: nothing to do
	if l := logSince(m, n); strings.Count(l, "add element inet vpngw bypass { 10.250.0.2 . 77.88.55.88 timeout 300s }") != 1 || len(m.Bypassed(c)) != 1 {
		t.Fatalf("bypass:\n%s", l)
	}
	// The same profile keeps it; new rules drop it; so does the end.
	n = len(m.Log)
	_ = m.AddSession(s)
	s.Profile = "rp-def"
	_ = m.AddSession(s)
	if l := logSince(m, n); strings.Count(l, "delete element inet vpngw bypass { 10.250.0.2 . 77.88.55.88 }") != 1 || len(m.Bypassed(c)) != 0 {
		t.Fatalf("profile change:\n%s", l)
	}
	_ = m.Bypass(c, a, time.Hour)
	n = len(m.Log)
	_ = m.RemoveSession(c)
	if l := logSince(m, n); !strings.Contains(l, "bypass { 10.250.0.2 . 77.88.55.88 timeout 1s }\ndelete element inet vpngw bypass") {
		t.Fatalf("remove:\n%s", l)
	}
}

// The periodic sync leaves what did not change alone: a set flushed and
// refilled can miss lookups while the transaction commits (on kernels
// before "nft_set_rbtree: continue traversal if element is inactive"), and
// a reply rule deleted and added again is missing in between. The exit
// tables throw this site's own networks back to the host's routes in case
// a packet misses the steer rule.
func TestSteadySync(t *testing.T) {
	local := []netip.Prefix{netip.MustParsePrefix("10.4.0.0/16")}
	m := newFW(t, &fakePlanner{}, Options{
		LocalNetworks: func() []netip.Prefix { return local },
		Allowances: func() []Allowance {
			return []Allowance{{Dev: "gp-dc2", Prefix: netip.MustParsePrefix("0.0.0.0/0")}}
		},
	})
	n := len(m.Log)
	_ = m.AddSession(Session{IP: netip.MustParseAddr("10.250.0.3"), Profile: "rp-x", Allow: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, Gateway: "lat"})
	l := logSince(m, n)
	throw, exit := strings.Index(l, "route replace throw 10.4.0.0/16 table 15301"), strings.Index(l, "route replace default dev gp-lat table 15301")
	if throw < 0 || exit < 0 || throw > exit {
		t.Errorf("the exit table must throw the local networks before its default route:\n%s", l)
	}
	m.Reconcile()
	n = len(m.Log)
	m.Reconcile()
	l = logSince(m, n)
	for _, bad := range []string{"flush set", "flush chain inet vpngw transit_mark", "rule del", "rule add"} {
		if strings.Contains(l, bad) {
			t.Errorf("an unchanged sync must not run %q:\n%s", bad, l)
		}
	}
	if !strings.Contains(l, "route replace default dev gp-lat table 15301") {
		t.Errorf("routes are still restored every sync:\n%s", l)
	}

	local = []netip.Prefix{netip.MustParsePrefix("10.5.0.0/16")}
	n = len(m.Log)
	m.Reconcile()
	l = logSince(m, n)
	for _, want := range []string{"flush set inet vpngw local_nets", "add element inet vpngw local_nets { 10.5.0.0/16 }",
		"route replace throw 10.5.0.0/16 table 15301", "route del throw 10.4.0.0/16 table 15301"} {
		if !strings.Contains(l, want) {
			t.Errorf("missing %q after the local networks changed:\n%s", want, l)
		}
	}
}
