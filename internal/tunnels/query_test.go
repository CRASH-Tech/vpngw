package tunnels

import (
	"net/netip"
	"slices"
	"testing"

	"vpngw/internal/policy"
)

func TestRulesOf(t *testing.T) {
	group := func() *policy.Profile {
		return &policy.Profile{ID: "g", Group: "vpn-internet", Allow: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, FullTunnel: true, Internet: true}
	}
	if r := RulesOf(group(), nil, nil); r != nil {
		t.Fatalf("no rules: %+v", r)
	}
	if r := RulesOf(nil, nil, nil); r != nil {
		t.Fatalf("no profile: %+v", r)
	}
	// The internet less a home network and Russian sites.
	p, _ := group().WithRules(policy.Rules{Logins: []policy.LoginRules{{Group: "vpn-internet", Entries: []string{"!192.168.1.0/24", "!*.ru"}}}})
	bypass := []netip.Addr{netip.MustParseAddr("77.88.55.88")}
	r := RulesOf(p, p, bypass)
	if r == nil || r.Only || r.Changed || !slices.Equal(r.Excluded, []string{"192.168.1.0/24"}) || !slices.Equal(r.Names, []string{"!ru"}) ||
		!slices.Equal(r.Bypass, []string{"77.88.55.88"}) {
		t.Fatalf("exclusions: %+v", r)
	}
	// A whitelist; the routes are of the group's profile still.
	w, _ := group().WithRules(policy.Rules{Logins: []policy.LoginRules{{Group: "vpn-internet", Entries: []string{"youtube.com"}}}})
	r = RulesOf(w, group(), nil)
	if r == nil || !r.Only || !r.Changed || !slices.Equal(r.Names, []string{"youtube.com"}) || len(r.Excluded) != 0 {
		t.Fatalf("whitelist: %+v", r)
	}
	// Rules gone, routes still of them: told.
	if r := RulesOf(group(), w, nil); r == nil || !r.Changed || r.Only {
		t.Fatalf("changed: %+v", r)
	}
}
