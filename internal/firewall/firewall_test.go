package firewall

import (
	"net/netip"
	"strings"
	"testing"
)

func TestScripts(t *testing.T) {
	m := New(Options{Pools: []netip.Prefix{netip.MustParsePrefix("10.250.0.0/20")}, EgressIface: "eth0", DryRun: true})
	if err := m.Init(); err != nil {
		t.Fatal(err)
	}
	base := m.Log[0]
	for _, want := range []string{"delete table inet vpngw", "ip saddr @pools ip saddr vmap @sess", "ip saddr @pools counter name dropped drop",
		"c2c_dropped drop", `oifname { "eth0" } counter masquerade`} {
		if !strings.Contains(base, want) {
			t.Errorf("base script lacks %q:\n%s", want, base)
		}
	}
	s := Session{IP: netip.MustParseAddr("10.250.0.2"), Profile: "rp-abc", Allow: []netip.Prefix{netip.MustParsePrefix("10.4.0.0/16")}, Gateway: "tunlat"}
	if err := m.AddSession(s); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(m.Log, "\n")
	for _, want := range []string{"add set inet vpngw a_abc", "add element inet vpngw a_abc { 10.4.0.0/16 }", "10.250.0.2 : jump p_abc",
		"sessmark { 10.250.0.2 : 0x76670001 }", "fwmark 0x76670001 lookup 15001", "default dev tunlat table 15001", `"tunlat"`} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in:\n%s", want, all)
		}
	}
	// A second session with the same profile reuses set and chain.
	n := len(m.Log)
	_ = m.AddSession(Session{IP: netip.MustParseAddr("10.250.0.3"), Profile: "rp-abc", Allow: s.Allow, Gateway: "tunlat"})
	if strings.Contains(strings.Join(m.Log[n:], "\n"), "add set") {
		t.Error("profile set must be created once")
	}
	if err := m.RemoveSession(s.IP); err != nil {
		t.Fatal(err)
	}
	_ = m.RemoveSession(netip.MustParseAddr("10.250.0.3"))
	if last := m.Log[len(m.Log)-1]; !strings.Contains(last, "delete chain inet vpngw p_abc") {
		t.Errorf("unused profile must be removed, got:\n%s", last)
	}
}
