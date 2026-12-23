package policy

import (
	"fmt"
	"math/rand"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

// The linear Subtract and paint against a check of single addresses.
func TestSubtractAndPaintByAddress(t *testing.T) {
	rnd := rand.New(rand.NewSource(1))
	base := v4(netip.MustParseAddr("10.0.0.0"))
	randPrefix := func() netip.Prefix {
		bits := 18 + rnd.Intn(15)
		p, _ := addr(base + uint32(rnd.Intn(1<<16))).Prefix(bits)
		return p
	}
	for round := 0; round < 200; round++ {
		var a, b []netip.Prefix
		var rules []netRule
		for i := 0; i < 1+rnd.Intn(8); i++ {
			a = append(a, randPrefix())
			b = append(b, randPrefix())
		}
		for i := 0; i < 1+rnd.Intn(10); i++ {
			rules = append(rules, netRule{randPrefix(), rnd.Intn(2) == 0})
		}
		sub, painted := Subtract(a, b), paint(rules)
		for i := 0; i < 300; i++ {
			x := addr(base + uint32(rnd.Intn(1<<16)))
			if Contains(sub, x) != (Contains(a, x) && !Contains(b, x)) {
				t.Fatalf("Subtract(%v, %v) wrong at %s: %v", a, b, x, sub)
			}
			// The most specific rule containing x decides; on a tie "!" wins.
			best, in := -1, false
			for _, r := range rules {
				if r.Prefix.Contains(x) && (r.Prefix.Bits() > best || r.Prefix.Bits() == best && r.Not) {
					best, in = r.Prefix.Bits(), !r.Not
				}
			}
			if Contains(painted, x) != in {
				t.Fatalf("paint(%v) wrong at %s: %v", rules, x, painted)
			}
		}
	}
}

func TestMostSpecificNetworks(t *testing.T) {
	p, err := Build("g", []GroupRoutes{{Routes: []string{"10.4.0.0/16", "!10.4.5.0/24", "10.4.5.10/32"}}}, nil, "")
	if err != nil || !Contains(p.Allow, netip.MustParseAddr("10.4.5.10")) || Contains(p.Allow, netip.MustParseAddr("10.4.5.11")) {
		t.Fatalf("most specific: %v %v", p, err)
	}
	p, _ = Build("g", []GroupRoutes{{Routes: []string{"10.4.5.0/24", "!10.4.5.0/24", "10.4.6.0/24"}}}, nil, "")
	if !reflect.DeepEqual(strs(p.Allow), []string{"10.4.6.0/24"}) {
		t.Fatalf("a tie goes to the exclusion: %v", p.Allow)
	}
}

func TestInternetWithExclusions(t *testing.T) {
	p, err := Build("inet", []GroupRoutes{{Routes: []string{"0.0.0.0/0", "!10.4.5.0/24"}}}, []netip.Addr{netip.MustParseAddr("9.9.9.9")}, "corp")
	if err != nil || p.FullTunnel || !p.Internet || len(p.DNS) != 1 || p.Domain != "corp" {
		t.Fatalf("internet less a network keeps the full-tunnel DNS: %+v %v", p, err)
	}
	split, _ := Build("dc", []GroupRoutes{{Routes: []string{"10.4.0.0/16"}}}, []netip.Addr{netip.MustParseAddr("9.9.9.9")}, "")
	if split.Internet || len(split.DNS) != 0 {
		t.Fatalf("split: %+v", split)
	}
}

func inetProfile(t *testing.T) *Profile {
	t.Helper()
	p, err := Build("vpn-inet", []GroupRoutes{{Routes: []string{"0.0.0.0/0"}, DNS: []string{"10.4.0.53"}, Gateway: "lat"}}, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRulesNoneKeepTheProfile(t *testing.T) {
	p := inetProfile(t)
	id := p.ID
	if q, notes := p.WithRules(Rules{Logins: []LoginRules{{Group: "other", Entries: []string{"10.0.0.0/8"}}}}); q.ID != id || notes != nil || !q.FullTunnel {
		t.Fatalf("rules of another login changed the profile: %+v %v", q, notes)
	}
}

func TestRulesExcludeHomeFromFullTunnel(t *testing.T) {
	p, notes := inetProfile(t).WithRules(Rules{Logins: []LoginRules{{Group: "vpn-inet", Entries: []string{"!192.168.1.0/24", "!172.20.0.0/16", "!bank.ru"}, OwnDNS: true}}})
	if len(notes) != 0 {
		t.Fatalf("notes: %v", notes)
	}
	if p.FullTunnel || !p.Internet || p.Only || !p.OwnDNS || len(p.DNS) != 1 || p.Gateway != "lat" {
		t.Fatalf("profile: %+v", p)
	}
	for _, a := range []string{"192.168.1.7", "172.20.3.4"} {
		if Contains(p.Allow, netip.MustParseAddr(a)) {
			t.Errorf("%s is routed", a)
		}
	}
	if !Contains(p.Allow, netip.MustParseAddr("8.8.8.8")) || !reflect.DeepEqual(strs(p.Keep), []string{"172.20.0.0/16", "192.168.1.0/24"}) {
		t.Fatalf("allow %v keep %v", p.Allow, p.Keep)
	}
	if p.Proxied() || !reflect.DeepEqual(p.Names, []string{"!bank.ru"}) {
		t.Fatalf("names: %v", p.Names)
	}
	// Routes must not cover the exclusions: 0/0 less two networks does not
	// fit 10 routes.
	if _, _, ok := Fit(p.Routes(), 10, 0, p.Keep); ok {
		t.Fatal("fit over the exclusions")
	}
	if out, _, ok := Fit(p.Routes(), 100, 3000, p.Keep); !ok || Overlaps(out, p.Keep) {
		t.Fatalf("fit: %v %v", out, ok)
	}
	if out, widened := Widen(p.Routes(), 10); !widened || len(out) > 10 {
		t.Fatalf("plain widening: %v", out)
	}
}

func TestRulesWhitelist(t *testing.T) {
	r := Rules{Logins: []LoginRules{{Group: "VPN-INET", Entries: []string{"!10.0.0.0/8", "10.4.0.0/16", "!10.4.5.0/24", "google.com", "!mail.google.com"}}}}
	p, notes := inetProfile(t).WithRules(r)
	if len(notes) != 0 {
		t.Fatalf("notes: %v", notes)
	}
	if !reflect.DeepEqual(strs(p.Allow), strs(Subtract(pfx("10.4.0.0/16"), pfx("10.4.5.0/24")))) {
		t.Fatalf("the /16 beats the /8: %v", p.Allow)
	}
	if !p.Only || p.Internet || len(p.DNS) != 0 || !p.Proxied() || len(p.Upstream) != 1 || p.Upstream[0].String() != "10.4.0.53" {
		t.Fatalf("whitelist: %+v", p)
	}
	nr := p.NameRules()
	if !nr.Proxy("www.google.com") || nr.Proxy("mail.google.com") || nr.Proxy("example.org") || !nr.Through(netip.MustParseAddr("142.250.1.1")) {
		t.Fatal("names of an internet login")
	}
	p = p.WithFullTunnelDNS([]netip.Addr{netip.MustParseAddr("1.1.1.1")}).WithDomainProxy(netip.MustParsePrefix("198.18.0.0/16"), netip.MustParseAddr("198.18.0.1"))
	if len(p.DNS) != 1 || p.DNS[0].String() != "198.18.0.1" || !Contains(p.Allow, netip.MustParseAddr("198.18.3.3")) {
		t.Fatalf("domain proxy: %+v", p)
	}
}

func TestRulesWhitelistWithinGroup(t *testing.T) {
	dc, _ := Build("vpn-dc1", []GroupRoutes{{Routes: []string{"10.4.0.0/16"}}}, nil, "")
	p, notes := dc.WithRules(Rules{Logins: []LoginRules{{Group: "vpn-dc1", Entries: []string{"10.0.0.0/8", "172.16.0.0/12", "jira.corp.lan"}}}})
	if !reflect.DeepEqual(strs(p.Allow), []string{"10.4.0.0/16"}) {
		t.Fatalf("allow: %v", p.Allow)
	}
	var texts []string
	errs := 0
	for _, n := range notes {
		texts = append(texts, n.Entry+": "+n.Text)
		if n.Error {
			errs++
		}
	}
	if len(notes) != 2 || errs != 1 || !strings.Contains(texts[0], "only 10.4.0.0/16") || !strings.Contains(texts[1], "does not give") {
		t.Fatalf("notes: %v", texts)
	}
	nr := p.NameRules()
	if !nr.Proxy("jira.corp.lan") || !nr.Through(netip.MustParseAddr("10.4.1.5")) || nr.Through(netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("a listed name goes through only inside the login's networks")
	}
	// An exclusion over a split tunnel takes networks away: a warning.
	_, notes = dc.WithRules(Rules{Logins: []LoginRules{{Group: "vpn-dc1", Entries: []string{"!10.4.5.0/24"}}}})
	if len(notes) != 1 || notes[0].Error || notes[0].Entry != "!10.4.5.0/24" {
		t.Fatalf("notes: %+v", notes)
	}
	// Excluding everything the login has.
	_, notes = dc.WithRules(Rules{Logins: []LoginRules{{Group: "vpn-dc1", Entries: []string{"!10.0.0.0/8"}}}})
	if !HasErrors(notes) {
		t.Fatalf("nothing left: %+v", notes)
	}
}

func TestRulesExcludeFromDomainGroup(t *testing.T) {
	g, _ := Build("vpn-proxy", []GroupRoutes{{Domains: []string{"youtube.com", "*.com"}, Gateway: "lat"}}, nil, "")
	p, _ := g.WithRules(Rules{Logins: []LoginRules{{Group: "vpn-proxy", Entries: []string{"!music.youtube.com", "!bank.com"}}}})
	nr := p.NameRules()
	if !nr.Proxy("www.youtube.com") || nr.Proxy("music.youtube.com") || nr.Proxy("online.bank.com") || !nr.Proxy("example.com") || nr.Proxy("example.org") {
		t.Fatal("group names less the user's")
	}
	if !nr.Through(netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("the group's names go wherever they resolve")
	}
	// A whitelist within the group's names.
	p, _ = g.WithRules(Rules{Logins: []LoginRules{{Group: "vpn-proxy", Entries: []string{"youtube.com", "example.org"}}}})
	nr = p.NameRules()
	if !nr.Proxy("youtube.com") || nr.Proxy("example.com") || nr.Proxy("example.org") {
		t.Fatal("whitelist within the group's names")
	}
}

func TestRulesNormalize(t *testing.T) {
	r := Rules{
		Logins: []LoginRules{
			{Group: "vpn-inet", Entries: []string{"10.1.1.1", "!youtube.com", "bad_/x", " !192.168.1.5/24 ", "!192.168.1.0/24", "!*.Bank.RU.", "!fd00::/8", "!0.0.0.0/0"}},
			{Group: "VPN-INET", Entries: []string{"10.2.0.0/16"}},
			{Group: "empty", Entries: []string{"  "}},
			{Group: "dns", OwnDNS: true},
		},
	}
	out, notes := r.Normalize()
	want := Rules{
		Logins: []LoginRules{{Group: "dns", OwnDNS: true}, {Group: "vpn-inet", Entries: []string{"10.1.1.1/32", "!youtube.com", "!192.168.1.0/24", "!bank.ru"}}},
	}
	if !reflect.DeepEqual(out, want) {
		t.Fatalf("normalized: %+v", out)
	}
	if len(notes) != 5 || !HasErrors(notes) {
		t.Fatalf("notes: %+v", notes)
	}
	var many Rules
	for i := 0; i <= MaxRuleNetworks; i++ {
		many.Logins = append(many.Logins, LoginRules{Group: fmt.Sprint("g", i), Entries: []string{"!" + addr(v4(netip.MustParseAddr("10.0.0.0"))+uint32(i)*256).String() + "/24"}})
	}
	if _, notes := many.Normalize(); len(notes) != 1 || !strings.Contains(notes[0].Text, "at most 100") {
		t.Fatalf("limit: %+v", notes)
	}
}

func TestRulesReserved(t *testing.T) {
	r := Rules{Logins: []LoginRules{{Group: "h", Entries: []string{"!10.0.0.0/8", "!192.168.1.0/24"}}, {Group: "g", Entries: []string{"!198.18.0.0/15", "10.240.0.0/20"}}}}
	notes := r.CheckReserved(pfx("10.240.0.0/20", "198.18.0.0/16"))
	if len(notes) != 2 || notes[0].Group != "h" || notes[1].Group != "g" || !strings.Contains(notes[0].Text, "10.240.0.0/20") {
		t.Fatalf("reserved: %+v", notes)
	}
}

func TestRulesEveryName(t *testing.T) {
	r := Rules{Logins: []LoginRules{{Group: "vpn-inet", Entries: []string{"*", "!*.ru", "!rhost.io"}}}}
	if _, notes := r.Normalize(); len(notes) != 0 {
		t.Fatalf("notes: %+v", notes)
	}
	p, notes := inetProfile(t).WithRules(r)
	if len(notes) != 0 || !p.Only || p.Internet || len(p.Allow) != 0 || !p.Proxied() {
		t.Fatalf("every name: %+v %+v", p, notes)
	}
	nr := p.NameRules()
	if !nr.Proxy("www.google.com") || nr.Proxy("ya.ru") || nr.Proxy("vpn-test.rhost.io") || !nr.Proxy("rhost.io.example.com") {
		t.Fatal("names")
	}
	p = p.WithDomainProxy(netip.MustParsePrefix("198.18.0.0/15"), netip.MustParseAddr("198.18.0.1"))
	if !reflect.DeepEqual(strs(p.Allow), []string{"198.18.0.0/15"}) {
		t.Fatalf("only the pool is routed: %v", p.Allow)
	}
	for _, bad := range []Rules{{Logins: []LoginRules{{Group: "g", Entries: []string{"!*"}}}}} {
		if _, notes := bad.Normalize(); !HasErrors(notes) {
			t.Errorf("%+v accepted", bad)
		}
	}
}

func TestRulesNoEffect(t *testing.T) {
	r := Rules{Logins: []LoginRules{{Group: "vpn-inet", Entries: []string{"10.1.0.0/16", "youtube.com", "!10.171.0.0/16", "!rhost.io", "!10.1.5.0/24", "!music.youtube.com"}}}}
	_, notes := inetProfile(t).WithRules(r)
	if len(notes) != 2 || notes[0].Entry != "!10.171.0.0/16" || notes[1].Entry != "!rhost.io" || !strings.Contains(notes[0].Text, "no effect") {
		t.Fatalf("notes: %+v", notes)
	}
}

func TestRulesFold(t *testing.T) {
	r := Rules{
		Exclude: []Exclusion{{Entry: "192.168.1.0/24", OwnDNS: true}, {Entry: "bank.com"}},
		Logins:  []LoginRules{{Group: "VPN-INET", Entries: []string{"example.com"}}},
	}
	got := r.Fold([]string{"", "vpn-inet"})
	want := Rules{Logins: []LoginRules{
		{Group: "VPN-INET", Entries: []string{"example.com", "!192.168.1.0/24", "!bank.com"}, OwnDNS: true},
		{Group: "", Entries: []string{"!192.168.1.0/24", "!bank.com"}, OwnDNS: true},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("fold: %+v", got)
	}
	if same := want.Fold([]string{"x"}); !reflect.DeepEqual(same, want) {
		t.Fatal("rules without the old list change")
	}
}

func TestRulesOwnDNSAlone(t *testing.T) {
	p, notes := inetProfile(t).WithRules(Rules{Logins: []LoginRules{{Group: "vpn-inet", OwnDNS: true}}})
	if len(notes) != 0 || !p.OwnDNS || !p.FullTunnel {
		t.Fatalf("own DNS without entries: %+v %v", p, notes)
	}
}

func TestSplitRoutes(t *testing.T) {
	got := strs(SplitRoutes(Subtract(pfx("0.0.0.0/0"), pfx("10.202.0.0/24"))))
	if got[0] != "1.0.0.0/8" || strings.HasPrefix(strings.Join(got, " "), "0.") {
		t.Fatalf("routes: %v", got)
	}
	if got := SplitRoutes(pfx("0.0.0.0/0")); strs(got)[0] != "0.0.0.0/0" {
		t.Fatal("a full tunnel stays")
	}
}

func TestTopLevelDomainSurvivesNormalize(t *testing.T) {
	r, notes := Rules{Logins: []LoginRules{{Group: "g", Entries: []string{"!.COM", "*.ru"}}}}.Normalize()
	if len(notes) != 0 || r.Logins[0].Entries[0] != "!*.com" || r.Logins[0].Entries[1] != "*.ru" {
		t.Fatalf("%+v %+v", r, notes)
	}
	if again, _ := r.Normalize(); again.Logins[0].Entries[1] != "*.ru" {
		t.Fatalf("again: %+v", again)
	}
}

// UsesVPNDNS is the panel's and the portal's "VPN DNS" (web/src/lib/rules
// usesVPNDNS): the gateway's DNS for names, or DNS servers given, unless
// the login keeps its own.
func TestUsesVPNDNS(t *testing.T) {
	dns := []netip.Addr{netip.MustParseAddr("10.0.0.53")}
	for _, c := range []struct {
		p    Profile
		want bool
	}{
		{Profile{}, false},
		{Profile{DNS: dns}, true},
		{Profile{DNS: dns, OwnDNS: true}, false},
		{Profile{Internet: true, Names: []string{"!example.org"}}, true},
		{Profile{Only: true, Names: []string{"example.org"}}, true},
		{Profile{Only: true, Names: []string{"!example.org"}}, false},
	} {
		if got := c.p.UsesVPNDNS(); got != c.want {
			t.Errorf("%+v: UsesVPNDNS() = %v, want %v", c.p, got, c.want)
		}
	}
}
