package policy

import (
	"encoding/json"
	"errors"
	"net/netip"
	"reflect"
	"testing"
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
	c, err := ParseClaim(json.RawMessage(`{"vpn-lat":{"vpnRoutes":["10.4.0.0/16","!10.4.5.0/24"],"vpnGateway":"tunlat","vpnDNS":["10.4.0.53"]},"vpn-inet":{"vpnRoutes":"0.0.0.0/0"}}`))
	if err != nil || len(c.Groups) != 2 || c.Groups["vpn-lat"].Gateway != "tunlat" || c.Groups["vpn-inet"].Routes[0] != "0.0.0.0/0" {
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
	p, err := Build("vpn-lat", []GroupRoutes{{Routes: []string{"10.4.0.0/16", "!10.4.5.0/24", "bogus", "fd00::/8"}, Gateway: "tunlat"}}, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if p.FullTunnel || p.Gateway != "tunlat" || len(p.Allow) != 8 || len(p.Warnings) != 2 {
		t.Fatalf("profile %+v", p)
	}
	p2, _ := Build("other-name", []GroupRoutes{{Routes: []string{"10.4.128.0/17", "10.4.0.0/16", "!10.4.5.0/24"}, Gateway: "tunlat"}}, nil, "")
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
	claim, _ := ParseClaim(json.RawMessage(`{"vpn-lat":{"vpnRoutes":["10.4.0.0/16"]},"vpn-inet":{"vpnRoutes":["0.0.0.0/0"]}}`))
	maps := []Mapping{{Group: "VPN-LAT", Routes: []string{"10.9.0.0/16"}}, {Group: "vpn-riga", Routes: []string{"10.20.0.0/16"}}, {Group: "not-member", Routes: []string{"10.30.0.0/16"}}}
	groups := []string{"vpn-lat", "vpn-inet", "vpn-riga"}

	p, err := Resolve("vpn-lat", claim, groups, maps, nil, "")
	if err != nil || !reflect.DeepEqual(strs(p.Allow), []string{"10.4.0.0/16", "10.9.0.0/16"}) {
		t.Fatalf("union of claim and mapping: %v %v", p, err)
	}
	if p, err = Resolve("vpn-riga", claim, groups, maps, nil, ""); err != nil || strs(p.Allow)[0] != "10.20.0.0/16" {
		t.Fatalf("mapping only: %v %v", p, err)
	}
	if _, err = Resolve("not-member", claim, groups, maps, nil, ""); err == nil {
		t.Fatal("mapping of a group the user is not in must not apply")
	}
	if _, err = Resolve("", claim, groups, maps, nil, ""); !errors.Is(err, ErrNoGroup) {
		t.Fatalf("several groups without suffix: %v", err)
	}
	single, _ := ParseClaim(json.RawMessage(`{"vpn-lat":{"vpnRoutes":["10.4.0.0/16"]}}`))
	if p, err = Resolve("", single, []string{"vpn-lat"}, nil, nil, ""); err != nil || p.Group != "vpn-lat" {
		t.Fatalf("single group default: %v %v", p, err)
	}
	if _, err = Resolve("", Claim{}, nil, nil, nil, ""); err == nil {
		t.Fatal("user without routes must be refused")
	}
}

func TestSplitLogin(t *testing.T) {
	for in, want := range map[string][2]string{
		"v.pupkin@vpn-riga":         {"v.pupkin", "vpn-riga"},
		"v.pupkin":                  {"v.pupkin", ""},
		"v.pupkin@corp.com@vpn-lat": {"v.pupkin@corp.com", "vpn-lat"},
	} {
		u, g := SplitLogin(in)
		if u != want[0] || g != want[1] {
			t.Errorf("SplitLogin(%q) = %q, %q", in, u, g)
		}
	}
}
