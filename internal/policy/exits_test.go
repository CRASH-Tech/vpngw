package policy

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

func TestParseRules(t *testing.T) {
	rs, err := ParseRules("0.0.0.0/0 balance lat nl; 192.168.1.0/24 pin office-a\n10.20.0.0/16 failover dc1, dc2;* deny test-site")
	if err != nil {
		t.Fatal(err)
	}
	if got := FormatRules(rs); got != "0.0.0.0/0 balance lat nl; 192.168.1.0/24 pin office-a; 10.20.0.0/16 failover dc1 dc2; * deny test-site" {
		t.Fatal(got)
	}
	for _, bad := range []string{"0.0.0.0/0 pin lat nl", "10.0.0.0/8 spread a", "10.0.0.0/8 pin", "* pin a", "x pin a",
		"0.0.0.0/0 pin a; 0.0.0.0/0 failover b c", "10.0.0.0/8 pin bad;name"} {
		if _, err := ParseRules(bad); err == nil {
			t.Errorf("%q must fail", bad)
		}
	}
	if rs, err := ParseRules("10.0.0.0/8 deny a; 10.0.0.0/8 pin b"); err != nil || len(rs) != 2 {
		t.Errorf("deny next to a rule for the same network is fine: %v", err)
	}
}

func TestRuleApplies(t *testing.T) {
	pfx := netip.MustParsePrefix
	inet, _ := ParseRule("0.0.0.0/0 pin lat")
	ten, _ := ParseRule("10.0.0.0/8 pin dc1")
	all, _ := ParseRule("* deny x")
	cases := []struct {
		r    Rule
		dst  string
		want bool
	}{
		{inet, "0.0.0.0/0", true}, {inet, "10.6.0.0/16", false}, // the internet is not every network
		{ten, "10.6.0.0/16", true}, {ten, "10.0.0.0/8", true}, {ten, "0.0.0.0/0", false}, {ten, "11.0.0.0/8", false},
		{all, "0.0.0.0/0", true}, {all, "10.6.0.0/16", true},
	}
	for _, c := range cases {
		if got := c.r.Applies(pfx(c.dst)); got != c.want {
			t.Errorf("%s for %s: %v", c.r, c.dst, got)
		}
	}
}

func rules(t *testing.T, s string) []Rule {
	t.Helper()
	rs, err := ParseRules(s)
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

func up(names ...string) []Candidate {
	var out []Candidate
	for _, n := range names {
		out = append(out, Candidate{Name: n, Up: true, Settled: true})
	}
	return out
}

func TestDecide(t *testing.T) {
	inet := netip.MustParsePrefix("0.0.0.0/0")
	net20 := netip.MustParsePrefix("10.20.0.0/16")
	self := Candidate{Name: "gw", Up: true, Settled: true, Self: true}
	exits := append(up("lat", "nl", "test-site"), self)

	// The internet without a rule: this host.
	if d := Decide(inet, exits, nil, nil, "u"); d.Chosen != "gw" {
		t.Fatalf("internet without a rule: %+v", d)
	}
	// pin: only that node, nothing while it is down.
	gw := rules(t, "0.0.0.0/0 pin lat")
	if d := Decide(inet, exits, nil, gw, "u"); d.Chosen != "lat" || d.Rule != "0.0.0.0/0 pin lat" {
		t.Fatalf("pin: %+v", d)
	}
	down := []Candidate{{Name: "lat"}, {Name: "nl", Up: true, Settled: true}}
	if d := Decide(inet, down, nil, gw, "u"); d.Chosen != "" {
		t.Fatalf("pinned node down: nothing, got %+v", d)
	}
	// failover: in order.
	fo := rules(t, "10.20.0.0/16 failover dc1 dc2")
	dcs := []Candidate{{Name: "dc2", Up: true, Settled: true}, {Name: "dc1", Up: true, Settled: true}, {Name: "dc3", Up: true, Settled: true}}
	if d := Decide(net20, dcs, nil, fo, "u"); d.Chosen != "dc1" || strings.Join(d.Order, ",") != "dc1,dc2" {
		t.Fatalf("failover: %+v", d)
	}
	dcs[1].Up = false
	if d := Decide(net20, dcs, nil, fo, "u"); d.Chosen != "dc2" {
		t.Fatalf("failover to dc2: %+v", d)
	}
	// Failback hold: dc1 is back but not settled; clients stay on dc2.
	dcs[1].Up = true
	dcs[1].Settled = false
	if d := Decide(net20, dcs, nil, fo, "u"); d.Chosen != "dc2" {
		t.Fatalf("failback before the hold: %+v", d)
	}
	// ...unless dc2 is gone too: then the unsettled one serves.
	dcs[0].Up = false
	if d := Decide(net20, dcs, nil, fo, "u"); d.Chosen != "dc1" {
		t.Fatalf("unsettled beats nothing: %+v", d)
	}
	// deny: never, from any matching rule.
	deny := rules(t, "* deny test-site; 0.0.0.0/0 balance lat test-site")
	for i := 0; i < 20; i++ {
		if d := Decide(inet, exits, nil, deny, fmt.Sprint("user", i)); d.Chosen != "lat" || len(d.Denied) != 1 {
			t.Fatalf("deny: %+v", d)
		}
	}
	// Group overrides win for the same network; the gateway's more
	// specific rules still apply.
	group := rules(t, "0.0.0.0/0 pin nl")
	if d := Decide(inet, exits, group, gw, "u"); d.Chosen != "nl" {
		t.Fatalf("group override: %+v", d)
	}
	both := rules(t, "0.0.0.0/0 pin lat; 10.20.0.0/16 pin dc2")
	if d := Decide(net20, up("dc1", "dc2"), rules(t, "* deny x"), both, "u"); d.Chosen != "dc2" {
		t.Fatalf("gateway rule for the network: %+v", d)
	}
}

func TestBalance(t *testing.T) {
	inet := netip.MustParsePrefix("0.0.0.0/0")
	bal := rules(t, "0.0.0.0/0 balance a b c")
	count := map[string]int{}
	first := map[string]string{}
	for i := 0; i < 600; i++ {
		key := fmt.Sprint("user", i)
		d := Decide(inet, up("a", "b", "c"), nil, bal, key)
		count[d.Chosen]++
		first[key] = d.Chosen
		if again := Decide(inet, up("c", "a", "b"), nil, bal, key); again.Chosen != d.Chosen {
			t.Fatal("a client keeps its node whatever the order of candidates")
		}
	}
	for _, n := range []string{"a", "b", "c"} {
		if count[n] < 140 {
			t.Errorf("node %s got only %d of 600 clients", n, count[n])
		}
	}
	// Losing c moves only c's clients.
	for key, was := range first {
		d := Decide(inet, append(up("a", "b"), Candidate{Name: "c"}), nil, bal, key)
		if was != "c" && d.Chosen != was {
			t.Fatalf("client %s moved from %s to %s", key, was, d.Chosen)
		}
		if was == "c" && d.Chosen == "c" {
			t.Fatal("c is down")
		}
	}
}

func TestDefaultTiers(t *testing.T) {
	dst := netip.MustParsePrefix("10.6.1.0/24")
	cands := []Candidate{{Name: "wide", Spec: 16, Up: true, Settled: true}, {Name: "x", Spec: 24, Up: true, Settled: true}, {Name: "y", Spec: 24, Up: true, Settled: true}}
	seen := map[string]bool{}
	for i := 0; i < 50; i++ {
		d := Decide(dst, cands, nil, nil, fmt.Sprint(i))
		seen[d.Chosen] = true
		if d.Order[2] != "wide" {
			t.Fatalf("the wider network comes last: %v", d.Order)
		}
	}
	if !seen["x"] || !seen["y"] || seen["wide"] {
		t.Fatalf("several nodes with the same network are balanced: %v", seen)
	}
	cands[1].Up, cands[2].Up = false, false
	if d := Decide(dst, cands, nil, nil, "k"); d.Chosen != "wide" {
		t.Fatalf("fallback to the wider network: %+v", d)
	}
}
