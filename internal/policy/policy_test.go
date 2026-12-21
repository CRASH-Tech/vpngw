package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

func pfx(ss ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func strs(ps []netip.Prefix) []string {
	out := []string{}
	for _, p := range ps {
		out = append(out, p.String())
	}
	return out
}

func TestAggregate(t *testing.T) {
	got := strs(Aggregate(pfx("10.0.0.0/24", "10.0.1.0/24", "10.0.0.128/25", "10.0.0.0/24", "192.168.1.0/24", "10.0.2.0/23")))
	want := []string{"10.0.0.0/22", "192.168.1.0/24"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestSubtract(t *testing.T) {
	got := strs(Subtract(pfx("10.4.0.0/16"), pfx("10.4.5.0/24")))
	want := []string{"10.4.0.0/22", "10.4.4.0/24", "10.4.6.0/23", "10.4.8.0/21", "10.4.16.0/20", "10.4.32.0/19", "10.4.64.0/18", "10.4.128.0/17"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	if len(Subtract(pfx("10.0.0.0/8"), pfx("0.0.0.0/0"))) != 0 {
		t.Fatal("full exclusion must leave nothing")
	}
	full := Subtract(pfx("0.0.0.0/0"), pfx("10.0.0.0/8"))
	if Contains(full, netip.MustParseAddr("10.1.1.1")) || !Contains(full, netip.MustParseAddr("8.8.8.8")) {
		t.Fatalf("bad full-tunnel exclusion %v", strs(full))
	}
}

func TestWiden(t *testing.T) {
	var in []netip.Prefix
	for i := 0; i < 50; i++ {
		in = append(in, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i * 2), 0, 0}), 24))
	}
	out, widened := Widen(in, 10)
	if !widened || len(out) > 10 {
		t.Fatalf("widen: %d routes, widened=%v", len(out), widened)
	}
	if !Covers(out, in) {
		t.Fatal("widened routes must cover the input")
	}
	if _, w := Widen(pfx("10.0.0.0/8"), 200); w {
		t.Fatal("nothing to widen")
	}
}

func TestParseClaimFormats(t *testing.T) {
	c, err := ParseClaim(json.RawMessage(`{"vpn-dc1":{"vpnRoutes":["10.4.0.0/16","!10.4.5.0/24"],"vpnGateway":"dc1","vpnDNS":["10.4.0.53"]},"vpn-internet":{"vpnRoutes":"0.0.0.0/0"}}`))
	if err != nil || len(c.Groups) != 2 || c.Groups["vpn-dc1"].Gateway != "dc1" || c.Groups["vpn-internet"].Routes[0] != "0.0.0.0/0" {
		t.Fatalf("object format: %+v %v", c, err)
	}
	c, err = ParseClaim(json.RawMessage(`["10.1.0.0/16", "!10.1.5.0/24"]`))
	if err != nil || c.Default == nil || len(c.Default.Routes) != 2 {
		t.Fatalf("array format: %+v %v", c, err)
	}
	c, err = ParseClaim(json.RawMessage(`"10.1.0.0/16, 10.2.0.0/16"`))
	if err != nil || c.Default == nil || len(c.Default.Routes) != 2 {
		t.Fatalf("string format: %+v %v", c, err)
	}
	c, _ = ParseClaim(nil)
	if c.Default != nil || len(c.Groups) != 0 {
		t.Fatal("empty claim")
	}
}

func TestBuildProfile(t *testing.T) {
	p, err := Build("vpn-dc1", []GroupRoutes{{Routes: []string{"10.4.0.0/16", "!10.4.5.0/24", "bogus", "fd00::/8"}, Gateway: "dc1"}}, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if p.FullTunnel || p.Gateway != "dc1" || len(p.Allow) != 8 || len(p.Warnings) != 2 {
		t.Fatalf("profile %+v", p)
	}
	p2, _ := Build("other-name", []GroupRoutes{{Routes: []string{"10.4.128.0/17", "10.4.0.0/16", "!10.4.5.0/24"}, Gateway: "dc1"}}, nil, "")
	if p.ID != p2.ID {
		t.Fatal("profile id must depend only on routes, DNS and gateway")
	}
	full, _ := Build("", []GroupRoutes{{Routes: []string{"0.0.0.0/0"}}}, []netip.Addr{netip.MustParseAddr("1.1.1.1")}, "corp")
	if !full.FullTunnel || len(full.Routes()) != 0 || full.DNS[0].String() != "1.1.1.1" || full.Domain != "corp" {
		t.Fatalf("full tunnel %+v", full)
	}
	if _, err := Build("x", []GroupRoutes{{Routes: []string{"!10.0.0.0/8"}}}, nil, ""); err == nil {
		t.Fatal("profile without routes must fail")
	}
	if _, err := Build("x", []GroupRoutes{{Routes: []string{"10.0.0.0/8"}, Gateway: "bad name;rm"}}, nil, ""); err == nil {
		t.Fatal("invalid gateway must fail")
	}
}

func TestResolve(t *testing.T) {
	claim, _ := ParseClaim(json.RawMessage(`{"vpn-dc1":{"vpnRoutes":["10.4.0.0/16"]},"vpn-internet":{"vpnRoutes":["0.0.0.0/0"]}}`))
	p, err := Resolve("VPN-DC1", claim, nil, "")
	if err != nil || p.Group != "vpn-dc1" || !reflect.DeepEqual(strs(p.Allow), []string{"10.4.0.0/16"}) {
		t.Fatalf("group lookup is case-insensitive: %v %v", p, err)
	}
	if _, err = Resolve("vpn-riga", claim, nil, ""); err == nil {
		t.Fatal("a group without routes in the claim must not be available")
	}
	if _, err = Resolve("", claim, nil, ""); err != nil {
		t.Fatalf("without a group: %v", err)
	}
	// Without a group: all networks of all groups, never 0.0.0.0/0, no gateway;
	// exclusions apply within their group only.
	multi, _ := ParseClaim(json.RawMessage(`{
		"vpn-inet": {"vpnRoutes": ["0.0.0.0/0", "!10.4.5.0/24"], "vpnGateway": "dc1", "vpnDNS": ["1.1.1.1"]},
		"vpn-dc1":  {"vpnRoutes": ["10.4.0.0/16"], "vpnDNS": ["10.0.0.53"]},
		"vpn-lat":  {"vpnRoutes": ["10.6.0.0/16", "!10.6.9.0/24"]}}`))
	p, err = Resolve("", multi, nil, "")
	if err != nil || p.FullTunnel || p.Gateway != "" || p.Group != "" ||
		!reflect.DeepEqual(strs(p.Allow), strs(Subtract(pfx("10.4.0.0/16", "10.6.0.0/16"), pfx("10.6.9.0/24")))) {
		t.Fatalf("merged profile: %+v %v", p, err)
	}
	if len(p.DNS) != 0 {
		t.Fatalf("the merged profile is split tunnel: no DNS, got %v", p.DNS)
	}
	if p, err = Resolve("vpn-inet", multi, nil, ""); err != nil || p.Gateway != "dc1" || p.FullTunnel {
		t.Fatalf("explicit group keeps the internet: %+v %v", p, err)
	}
	inet, _ := ParseClaim(json.RawMessage(`{"vpn-inet":{"vpnRoutes":["0.0.0.0/0"]}}`))
	if _, err = Resolve("", inet, nil, ""); !errors.Is(err, ErrInternetOnly) {
		t.Fatalf("internet-only groups need the group in the login: %v", err)
	}
	single, _ := ParseClaim(json.RawMessage(`{"vpn-dc1":{"vpnRoutes":["10.4.0.0/16"]}}`))
	if p, err = Resolve("", single, nil, ""); err != nil || !reflect.DeepEqual(strs(p.Allow), []string{"10.4.0.0/16"}) {
		t.Fatalf("single group without suffix: %v %v", p, err)
	}
	legacy, _ := ParseClaim(json.RawMessage(`["0.0.0.0/0"]`))
	if p, err = Resolve("", legacy, nil, ""); err != nil || !p.FullTunnel {
		t.Fatalf("ungrouped claim keeps its routes: %v %v", p, err)
	}
	if _, err = Resolve("", Claim{}, nil, ""); err == nil {
		t.Fatal("user without routes must be refused")
	}
}

func TestSplitLogin(t *testing.T) {
	for in, want := range map[string][2]string{
		"v.pupkin@vpn-riga":         {"v.pupkin", "vpn-riga"},
		"v.pupkin":                  {"v.pupkin", ""},
		"v.pupkin@corp.com@vpn-dc1": {"v.pupkin@corp.com", "vpn-dc1"},
	} {
		u, g := SplitLogin(in)
		if u != want[0] || g != want[1] {
			t.Errorf("SplitLogin(%q) = %q, %q", in, u, g)
		}
	}
}

func TestFullTunnelDNS(t *testing.T) {
	fb := []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	full, _ := Build("inet", []GroupRoutes{{Routes: []string{"0.0.0.0/0"}}}, nil, "")
	id := full.ID
	if full.WithFullTunnelDNS(fb); len(full.DNS) != 1 || full.ID == id {
		t.Fatalf("full tunnel without DNS gets the fallback: %v", full.DNS)
	}
	own, _ := Build("inet", []GroupRoutes{{Routes: []string{"0.0.0.0/0"}, DNS: []string{"10.6.10.251"}}}, nil, "")
	if own.WithFullTunnelDNS(fb); own.DNS[0].String() != "10.6.10.251" {
		t.Fatal("group DNS wins")
	}
	split, _ := Build("lat", []GroupRoutes{{Routes: []string{"10.6.0.0/16"}}}, nil, "")
	if split.WithFullTunnelDNS(fb); len(split.DNS) != 0 {
		t.Fatal("split tunnel keeps the client's DNS")
	}
}

func TestGatewayAsRule(t *testing.T) {
	p, _ := Build("vpn-inet", []GroupRoutes{{Routes: []string{"0.0.0.0/0"}, Gateway: "lat,nl"}}, nil, "")
	if len(p.Exits) != 1 || p.Exits[0].String() != "0.0.0.0/0 balance lat nl" {
		t.Fatalf("vpnGateway lat,nl = balance: %+v", p.Exits)
	}
	one, _ := Build("vpn-inet", []GroupRoutes{{Routes: []string{"0.0.0.0/0"}, Gateway: "lat"}}, nil, "")
	if one.Exits[0].String() != "0.0.0.0/0 pin lat" || one.ID == p.ID {
		t.Fatalf("vpnGateway lat = pin: %+v", one.Exits)
	}
	// vpnPolicy for the internet wins over vpnGateway.
	pol, _ := Build("vpn-inet", []GroupRoutes{{Routes: []string{"0.0.0.0/0"}, Gateway: "lat",
		Policy: []string{"0.0.0.0/0 failover nl lat", "10.6.0.0/16 pin dc1", "garbage"}}}, nil, "")
	if got := FormatRules(pol.Exits); got != "0.0.0.0/0 failover nl lat; 10.6.0.0/16 pin dc1" {
		t.Fatalf("rules: %s", got)
	}
	if len(pol.Warnings) != 1 || !strings.Contains(pol.Warnings[0], "garbage") {
		t.Fatalf("warnings: %v", pol.Warnings)
	}
}

func TestPolicyClaim(t *testing.T) {
	c, err := ParseClaim(json.RawMessage(`{"vpn-a": {"vpnRoutes": ["0.0.0.0/0"], "vpnPolicy": {"0.0.0.0/0": "failover lat nl", "10.6.0.0/16": "pin lat"}},
		"vpn-b": {"vpnRoutes": ["10.7.0.0/16"], "vpnPolicy": "* deny test; 10.7.0.0/16 balance x y"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(c.Groups["vpn-a"].Policy, "|"); got != "0.0.0.0/0 failover lat nl|10.6.0.0/16 pin lat" {
		t.Fatalf("map form: %s", got)
	}
	if got := strings.Join(c.Groups["vpn-b"].Policy, "|"); got != "* deny test|10.7.0.0/16 balance x y" {
		t.Fatalf("string form: %s", got)
	}
	// The login without a group merges the rules (without the internet).
	p, err := Resolve("", c, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if got := FormatRules(p.Exits); got != "* deny test; 10.6.0.0/16 pin lat; 10.7.0.0/16 balance x y" {
		t.Fatalf("merged: %s", got)
	}
}

func TestDNSOnlyForFullTunnel(t *testing.T) {
	def := []netip.Addr{netip.MustParseAddr("10.0.0.53")}
	split, _ := Build("lat", []GroupRoutes{{Routes: []string{"10.4.0.0/16"}, DNS: []string{"10.4.0.53"}, Domain: "corp.lan"}}, def, "corp.lan")
	if len(split.DNS) != 0 || split.Domain != "" {
		t.Fatalf("split tunnel keeps the client's resolvers: %v %q", split.DNS, split.Domain)
	}
	full, _ := Build("inet", []GroupRoutes{{Routes: []string{"0.0.0.0/0"}}}, def, "corp.lan")
	if len(full.DNS) != 1 || full.Domain != "corp.lan" {
		t.Fatalf("full tunnel gets DNS: %v %q", full.DNS, full.Domain)
	}
}

func TestDomains(t *testing.T) {
	claim, err := ParseClaim([]byte(`{
		"vpn-proxy": {"vpnRoutes": ["10.1.0.0/16"], "vpnDomains": ["*.YouTube.com.", "googlevideo.com", "bad!domain.com", "*.org", "youtu.be", "*.youtu.be", "net"], "vpnDNS": ["8.8.8.8"], "vpnGateway": "lat"},
		"vpn-only": {"vpnDomains": "example.org"},
		"vpn-lat": {"vpnRoutes": ["10.4.0.0/16"]}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	p, err := Resolve("vpn-proxy", claim, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(p.Domains, " ") != "googlevideo.com org youtu.be youtube.com" || len(p.Upstream) != 1 || len(p.DNS) != 0 || len(p.Warnings) != 2 {
		t.Fatalf("domains: %+v", p)
	}
	pool := netip.MustParsePrefix("198.18.0.0/16")
	id := p.ID
	p.WithDomainProxy(pool, netip.MustParseAddr("198.18.0.1"))
	if p.ID == id || len(p.DNS) != 1 || p.DNS[0].String() != "198.18.0.1" || len(p.Allow) != 2 || len(p.Networks()) != 1 || p.FullTunnel {
		t.Fatalf("with pool: %+v", p)
	}
	if !MatchDomain(p.Domains, "www.youtube.com.") || !MatchDomain(p.Domains, "YOUTUBE.COM") || MatchDomain(p.Domains, "notyoutube.com") ||
		!MatchDomain(p.Domains, "wikipedia.org") || MatchDomain(p.Domains, "example.net") {
		t.Fatal("match")
	}
	// A group with only domains is a valid login.
	if p, err := Resolve("vpn-only", claim, nil, ""); err != nil || len(p.Allow) != 0 || len(p.Domains) != 1 {
		t.Fatalf("domains only: %+v %v", p, err)
	}
	// The plain login never gets domains.
	if p, err := Resolve("", claim, nil, ""); err != nil || len(p.Domains) != 0 || len(p.Upstream) != 0 {
		t.Fatalf("plain: %+v %v", p, err)
	}
	// No pool: domains are dropped with a warning.
	p, _ = Resolve("vpn-proxy", claim, nil, "")
	p.WithDomainProxy(netip.Prefix{}, netip.Addr{})
	if len(p.Domains) != 0 || len(p.DNS) != 0 {
		t.Fatalf("no pool: %+v", p)
	}
}

func TestDomainExclusions(t *testing.T) {
	claim, _ := ParseClaim([]byte(`{
		"vpn-proxy": {"vpnDomains": ["*.com", "!google.com", "maps.google.com", "youtu.be", "*.youtu.be", "!Mail.Youtu.Be"]},
		"vpn-none": {"vpnDomains": ["!google.com"], "vpnRoutes": ["10.1.0.0/16"]}
	}`))
	p, err := Resolve("vpn-proxy", claim, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(p.DomainLabels(), " ") + " | " + strings.Join(p.ExceptLabels(), " "); got != "*.com maps.google.com youtu.be | google.com mail.youtu.be" {
		t.Fatal(got)
	}
	for name, want := range map[string]bool{
		"example.com": true, "google.com": false, "www.google.com": false, "maps.google.com": true,
		"a.maps.google.com": true, "youtu.be": true, "mail.youtu.be": false, "x.mail.youtu.be": false, "example.org": false,
	} {
		if MatchDomain(p.Domains, name) != want {
			t.Errorf("%s: want %v", name, want)
		}
	}
	if MatchDomain([]string{"example.com", "!example.com"}, "example.com") {
		t.Error("on a tie the exclusion wins")
	}
	// Only exclusions: no domain proxy at all.
	if p, err := Resolve("vpn-none", claim, nil, ""); err != nil || p.Domains != nil {
		t.Fatalf("only exclusions: %+v %v", p, err)
	}
}

func TestLargeLists(t *testing.T) {
	var routes []netip.Prefix
	for i := 0; i < 20000; i++ { // non-adjacent /28s: nothing aggregates
		routes = append(routes, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 0}), 28))
	}
	start := time.Now()
	out, widened := WidenTo(routes, 200, 3000)
	if !widened || len(out) > 200 || routeBytes(out) > 3000 || !Covers(out, routes) {
		t.Fatalf("widened %v: %d prefixes, %d bytes", widened, len(out), routeBytes(out))
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("20000 routes took %v", d)
	}
	var ds []string
	for i := 0; i < 100000; i++ {
		ds = append(ds, fmt.Sprintf("site%d.example", i))
	}
	set := NewDomainSet(append(ds, "!site7.example"))
	if !set.Match("www.site42.example") || set.Match("site7.example") || set.Match("google.com") || set.Len() != 100001 {
		t.Fatal("domain set")
	}
}

func TestResolvePool(t *testing.T) {
	claim, _ := ParseClaim(json.RawMessage(`{
		"vpn-dc":   {"vpnRoutes": ["10.4.0.0/16"], "vpnPool": "10.241.0.9/24"},
		"vpn-dc2":  {"vpnRoutes": ["10.5.0.0/16"], "vpnPool": "10.241.0.0/24"},
		"vpn-lab":  {"vpnRoutes": ["10.6.0.0/16"]},
		"vpn-misc": {"vpnRoutes": ["10.7.0.0/16"], "vpnPool": "10.242.0.0/24"},
		"vpn-bad":  {"vpnRoutes": ["10.8.0.0/16"], "vpnPool": "10.243.0.0/30"}}`))
	p, err := Resolve("vpn-dc", claim, nil, "")
	if err != nil || p.ClientPool.String() != "10.241.0.0/24" {
		t.Fatalf("group pool: %+v %v", p, err)
	}
	if p, err := Resolve("vpn-lab", claim, nil, ""); err != nil || p.ClientPool.IsValid() {
		t.Fatalf("no pool: the site's: %+v %v", p, err)
	}
	if _, err := Resolve("vpn-bad", claim, nil, ""); err == nil || !strings.Contains(err.Error(), "vpnPool") {
		t.Fatalf("an invalid pool refuses the login: %v", err)
	}
	if _, err := Resolve("", claim, nil, ""); err == nil || !strings.Contains(err.Error(), "vpnPool") {
		t.Fatalf("a group with an invalid pool refuses the merged login: %v", err)
	}
	differ, _ := ParseClaim(json.RawMessage(`{
		"vpn-dc":   {"vpnRoutes": ["10.4.0.0/16"], "vpnPool": "10.241.0.0/24"},
		"vpn-misc": {"vpnRoutes": ["10.7.0.0/16"], "vpnPool": "10.242.0.0/24"}}`))
	if _, err := Resolve("", differ, nil, ""); err == nil || !strings.Contains(err.Error(), "user@group") {
		t.Fatalf("groups with different pools: %v", err)
	}
	// Without a group: the pool the groups naming one agree on.
	agree, _ := ParseClaim(json.RawMessage(`{
		"vpn-dc":  {"vpnRoutes": ["10.4.0.0/16"], "vpnPool": "10.241.0.0/24"},
		"vpn-dc2": {"vpnRoutes": ["10.5.0.0/16"], "vpnPool": "10.241.0.0/24"},
		"vpn-lab": {"vpnRoutes": ["10.6.0.0/16"]}}`))
	p, err = Resolve("", agree, nil, "")
	if err != nil || p.ClientPool.String() != "10.241.0.0/24" || len(p.Allow) != 2 {
		t.Fatalf("merged: %+v %v", p, err)
	}
	q, _ := Resolve("vpn-lab", agree, nil, "")
	r, _ := Build("vpn-lab", []GroupRoutes{{Routes: []string{"10.6.0.0/16"}, Pool: "10.241.0.0/24"}}, nil, "")
	if q.ID == r.ID {
		t.Fatal("the pool is part of the profile's identity")
	}
}
