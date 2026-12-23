package openvpn

import (
	"net/netip"
	"strings"
	"testing"

	"vpngw/internal/policy"
)

func TestProfileLines(t *testing.T) {
	dns := []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	full, _ := policy.Build("inet", []policy.GroupRoutes{{Routes: []string{"0.0.0.0/0"}}}, dns, "")
	got := strings.Join(profileLines(full), "\n")
	want := "push \"redirect-gateway def1 bypass-dhcp\"\npush \"dhcp-option DNS 1.1.1.1\"\npush \"block-outside-dns\""
	if got != want {
		t.Fatalf("full tunnel:\n%s", got)
	}
	// The internet less a home network and another VPN's network with its
	// own DNS: one net_gateway route each, no block-outside-dns.
	home, _ := policy.Build("inet", []policy.GroupRoutes{{Routes: []string{"0.0.0.0/0"}}}, dns, "")
	home, _ = home.WithRules(policy.Rules{Logins: []policy.LoginRules{{Group: "inet", Entries: []string{"!192.168.1.0/24", "!172.20.0.0/16"}, OwnDNS: true}}})
	got = strings.Join(profileLines(home), "\n")
	want = "push \"redirect-gateway def1 bypass-dhcp\"\n" +
		"push \"route 172.20.0.0 255.255.0.0 net_gateway\"\n" +
		"push \"route 192.168.1.0 255.255.255.0 net_gateway\"\n" +
		"push \"dhcp-option DNS 1.1.1.1\""
	if got != want {
		t.Fatalf("internet less networks:\n%s", got)
	}
	split, _ := policy.Build("dc", []policy.GroupRoutes{{Routes: []string{"10.4.0.0/16"}}}, dns, "")
	if got := strings.Join(profileLines(split), "\n"); got != "push \"route 10.4.0.0 255.255.0.0\"" {
		t.Fatalf("split:\n%s", got)
	}
}
