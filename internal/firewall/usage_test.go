package firewall

import (
	"context"
	"net/netip"
	"strings"
	"testing"
)

// As nft 1.1.3 lists a dynamic set with counters.
const usageOutJSON = `{"nftables": [{"metainfo": {"version": "1.1.3", "json_schema_version": 1}}, {"set": {"family": "inet", "name": "usage_out", "table": "vpngw", "type": ["ipv4_addr", "ifname"], "handle": 2, "size": 65536, "flags": ["timeout", "dynamic"], "timeout": 3600, "elem": [
 {"elem": {"val": {"concat": ["10.250.0.2", "gp-vpn-test2"]}, "expires": 3599, "counter": {"packets": 4, "bytes": 1000}}},
 {"elem": {"val": {"concat": ["10.250.0.2", "ens18"]}, "expires": 3599, "counter": {"packets": 3, "bytes": 300}}},
 {"elem": {"val": {"concat": ["10.250.0.3", "ens18"]}, "expires": 3599, "counter": {"packets": 1, "bytes": 60}}}]}}]}`

const usageInJSON = `{"nftables": [{"set": {"name": "usage_in", "elem": [
 {"elem": {"val": {"concat": ["10.250.0.2", "gp-vpn-test2"]}, "counter": {"packets": 9, "bytes": 9000}}}]}}]}`

const usageEmptyJSON = `{"nftables": [{"set": {"name": "usage_in", "table": "vpngw"}}]}`

func TestUsageRules(t *testing.T) {
	m := newFW(t, &fakePlanner{}, Options{EgressIface: "eth0"})
	base := m.Log[0]
	for _, want := range []string{"set usage_out { type ipv4_addr . ifname;", "set usage_in {",
		"hook postrouting priority filter", "ip saddr @pools update @usage_out { ip saddr . oifname counter }"} {
		if !strings.Contains(base, want) {
			t.Errorf("base script lacks %q:\n%s", want, base)
		}
	}
	// Counting must be a rule of its own, before the one that accepts.
	fwd := m.forwardRules()
	ui, ai := -1, -1
	for i, r := range fwd {
		if r == usageInRule {
			ui = i
		}
		if r == "ip daddr @pools ct state established,related accept" {
			ai = i
		}
	}
	if ui < 0 || ai < 0 || ui > ai || strings.Contains(usageInRule, "accept") {
		t.Errorf("download counting must precede the accepting rule: %q", fwd)
	}
}

func TestParseUsage(t *testing.T) {
	es, err := parseUsage(usageOutJSON)
	if err != nil || len(es) != 3 {
		t.Fatalf("%v %+v", err, es)
	}
	if es[0].ip != netip.MustParseAddr("10.250.0.2") || es[0].iface != "gp-vpn-test2" || es[0].bytes != 1000 {
		t.Errorf("%+v", es[0])
	}
	if es, err := parseUsage(usageEmptyJSON); err != nil || len(es) != 0 {
		t.Errorf("empty set: %v %+v", err, es)
	}
	if _, err := parseUsage("not json"); err == nil {
		t.Error("garbage parsed")
	}
}

func TestSessionUsage(t *testing.T) {
	m := newFW(t, &fakePlanner{}, Options{EgressIface: "eth0"})
	var scripts []string
	m.run = func(_ context.Context, name, stdin string, args ...string) (string, error) {
		if len(args) > 4 && args[1] == "list" {
			if args[5] == "usage_out" {
				return usageOutJSON, nil
			}
			return usageInJSON, nil
		}
		scripts = append(scripts, stdin)
		return "", nil
	}
	ip := netip.MustParseAddr("10.250.0.2")
	got, err := m.SessionUsage(ip)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != (IfaceUsage{Iface: "gp-vpn-test2", Out: 1000, In: 9000}) || got[1] != (IfaceUsage{Iface: "ens18", Out: 300}) {
		t.Errorf("%+v", got)
	}
	if err := m.AddSession(Session{IP: ip, Profile: "rp-a", Key: "alice"}); err != nil {
		t.Fatal(err)
	}
	scripts = nil
	if err := m.RemoveSession(ip); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(scripts, "\n")
	for _, want := range []string{`delete element inet vpngw usage_out { 10.250.0.2 . "gp-vpn-test2" }`,
		`delete element inet vpngw usage_out { 10.250.0.2 . "ens18" }`, `delete element inet vpngw usage_in { 10.250.0.2 . "gp-vpn-test2" }`} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in:\n%s", want, all)
		}
	}
	if strings.Contains(all, "10.250.0.3 .") {
		t.Errorf("another session's counters removed:\n%s", all)
	}
}
