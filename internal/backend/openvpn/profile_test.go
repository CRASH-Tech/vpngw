package openvpn

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"vpngw/internal/policy"
)

func TestProfileLines(t *testing.T) {
	dns := []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	full, _ := policy.Build("inet", []policy.GroupRoutes{{Routes: []string{"0.0.0.0/0"}}}, dns, "")
	got := strings.Join(profileLines(full, false), "\n")
	want := "push \"redirect-gateway def1 bypass-dhcp\"\npush \"dhcp-option DNS 1.1.1.1\"\npush \"block-outside-dns\""
	if got != want {
		t.Fatalf("full tunnel:\n%s", got)
	}
	// The internet less a home network and another VPN's network with its
	// own DNS: one net_gateway route each, no block-outside-dns.
	home, _ := policy.Build("inet", []policy.GroupRoutes{{Routes: []string{"0.0.0.0/0"}}}, dns, "")
	home, _ = home.WithRules(policy.Rules{Logins: []policy.LoginRules{{Group: "inet", Entries: []string{"!192.168.1.0/24", "!172.20.0.0/16"}, OwnDNS: true}}})
	got = strings.Join(profileLines(home, false), "\n")
	want = "push \"redirect-gateway def1 bypass-dhcp\"\n" +
		"push \"route 172.20.0.0 255.255.0.0 net_gateway\"\n" +
		"push \"route 192.168.1.0 255.255.255.0 net_gateway\"\n" +
		"push \"dhcp-option DNS 1.1.1.1\""
	if got != want {
		t.Fatalf("internet less networks:\n%s", got)
	}
	split, _ := policy.Build("dc", []policy.GroupRoutes{{Routes: []string{"10.4.0.0/16"}}}, dns, "")
	if got := strings.Join(profileLines(split, false), "\n"); got != "push \"route 10.4.0.0 255.255.0.0\"" {
		t.Fatalf("split:\n%s", got)
	}
}

// A client that reads one PUSH_REPLY and has no net_gateway (RouterOS).
func TestProfileLinesBasic(t *testing.T) {
	dns := []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	home, _ := policy.Build("inet", []policy.GroupRoutes{{Routes: []string{"0.0.0.0/0"}}}, dns, "")
	home, _ = home.WithRules(policy.Rules{Logins: []policy.LoginRules{{Group: "inet", Entries: []string{"!192.168.1.0/24"}}}})
	if got := strings.Join(profileLines(home, true), "\n"); got != "push \"redirect-gateway def1\"\npush \"dhcp-option DNS 1.1.1.1\"" {
		t.Fatalf("internet less a network:\n%s", got)
	}
	var routes []string
	for i := range 300 {
		routes = append(routes, fmt.Sprintf("10.%d.%d.0/24", 100+i/100, i%100*2))
	}
	many, _ := policy.Build("dc", []policy.GroupRoutes{{Routes: routes}}, dns, "corp.example.com")
	covered := func(lines []string) {
		t.Helper()
		if n := pushBytes(lines); n > basicPushBytes {
			t.Fatalf("%d bytes in %d options", n, len(lines))
		}
		for _, r := range many.Routes() {
			ok := false
			for _, l := range lines {
				var ip, mask string
				if n, _ := fmt.Sscanf(l, "push \"route %s %s", &ip, &mask); n == 2 {
					m := netip.MustParseAddr(strings.TrimSuffix(mask, "\"")).As4()
					bits := 0
					for _, b := range m {
						for ; b != 0; b <<= 1 {
							bits++
						}
					}
					ok = ok || netip.PrefixFrom(netip.MustParseAddr(ip), bits).Contains(r.Addr())
				}
			}
			if !ok {
				t.Fatalf("%s is not covered by\n%s", r, strings.Join(lines, "\n"))
			}
		}
	}
	covered(profileLines(many, true))
	// Exclusions the short list cannot keep: wider rather than too long.
	var not []string
	for i := range 100 {
		not = append(not, fmt.Sprintf("!10.100.%d.0/24", i*2+1))
	}
	many, _ = many.WithRules(policy.Rules{Logins: []policy.LoginRules{{Group: "dc", Entries: not}}})
	covered(profileLines(many, true))
}
