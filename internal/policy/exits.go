package policy

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// Exit rule modes: where traffic for a network leaves the mesh.
const (
	Pin      = "pin"      // only this node; nothing while it is down
	Deny     = "deny"     // never these nodes
	Failover = "failover" // the first node that is up, in this order
	Balance  = "balance"  // clients spread over the nodes, each stays on one
)

// Rule steers traffic for a network to exit nodes (gateway rules,
// TUNNEL_POLICY, and group overrides, vpnPolicy).
type Rule struct {
	// Network is the destination; invalid = "*", every network. 0.0.0.0/0
	// is the internet only: it never applies to other networks.
	Network netip.Prefix
	Mode    string
	Nodes   []string
}

// All reports whether the rule is for every network ("*").
func (r Rule) All() bool { return !r.Network.IsValid() }

// NetworkString returns the network as written in rules.
func (r Rule) NetworkString() string {
	if r.All() {
		return "*"
	}
	return r.Network.String()
}

func (r Rule) String() string {
	return r.NetworkString() + " " + r.Mode + " " + strings.Join(r.Nodes, " ")
}

// Applies reports whether the rule is for traffic to dst.
func (r Rule) Applies(dst netip.Prefix) bool {
	switch {
	case r.All():
		return true
	case r.Network.Bits() == 0:
		return dst.Bits() == 0
	default:
		return dst.Bits() > 0 && r.Network.Bits() <= dst.Bits() && r.Network.Contains(dst.Addr())
	}
}

// specificity orders rules for one destination: the longest network wins,
// "*" is the weakest.
func (r Rule) specificity() int {
	if r.All() {
		return -1
	}
	return r.Network.Bits()
}

// FormatRules writes rules the way ParseRules reads them.
func FormatRules(rules []Rule) string {
	s := make([]string, len(rules))
	for i, r := range rules {
		s[i] = r.String()
	}
	return strings.Join(s, "; ")
}

// ParseRules reads rules separated by ';' or new lines, each
// "<network|*> <mode> <node>...": "0.0.0.0/0 balance lat nl; * deny test".
// Node names are compared case-insensitively.
func ParseRules(s string) ([]Rule, error) {
	var out []Rule
	for _, line := range strings.FieldsFunc(s, func(r rune) bool { return r == ';' || r == '\n' }) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		r, err := ParseRule(line)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if err := checkDuplicates(out); err != nil {
		return nil, err
	}
	return out, nil
}

// ParseRule reads one rule: "<network|*> <mode> <node>...".
func ParseRule(s string) (Rule, error) {
	f := strings.FieldsFunc(s, func(r rune) bool { return r == ' ' || r == ',' || r == '\t' })
	if len(f) < 2 {
		return Rule{}, fmt.Errorf("%q: need <network> <pin|failover|balance|deny> <nodes>", strings.TrimSpace(s))
	}
	var r Rule
	if f[0] != "*" {
		p, err := parsePrefix(f[0])
		if err != nil || !p.Addr().Is4() {
			return Rule{}, fmt.Errorf("%q: %q is not an IPv4 network or *", strings.TrimSpace(s), f[0])
		}
		r.Network = p
	}
	r.Mode = strings.ToLower(f[1])
	switch r.Mode {
	case Pin, Deny, Failover, Balance:
	default:
		return Rule{}, fmt.Errorf("%q: mode %q: use pin, failover, balance or deny", strings.TrimSpace(s), f[1])
	}
	seen := map[string]bool{}
	for _, n := range f[2:] {
		if err := ValidGateway(n); err != nil {
			return Rule{}, fmt.Errorf("%q: %v", strings.TrimSpace(s), err)
		}
		if !seen[strings.ToLower(n)] {
			seen[strings.ToLower(n)] = true
			r.Nodes = append(r.Nodes, n)
		}
	}
	switch {
	case len(r.Nodes) == 0:
		return Rule{}, fmt.Errorf("%q: name at least one node", strings.TrimSpace(s))
	case r.Mode == Pin && len(r.Nodes) > 1:
		return Rule{}, fmt.Errorf("%q: pin takes one node (failover or balance take several)", strings.TrimSpace(s))
	case r.All() && r.Mode != Deny:
		return Rule{}, fmt.Errorf("%q: * only with deny; name the network (0.0.0.0/0 is the internet)", strings.TrimSpace(s))
	}
	return r, nil
}

// checkDuplicates refuses two rules choosing exits for the same network.
func checkDuplicates(rules []Rule) error {
	seen := map[string]bool{}
	for _, r := range rules {
		if r.Mode == Deny {
			continue
		}
		if seen[r.NetworkString()] {
			return fmt.Errorf("two rules for %s: merge them into one", r.NetworkString())
		}
		seen[r.NetworkString()] = true
	}
	return nil
}

// GatewayRule turns a vpnGateway value into a rule for the internet:
// "lat" pins lat, "lat,nl" balances over both.
func GatewayRule(gw string) (Rule, error) {
	if err := ValidGatewayList(gw); err != nil {
		return Rule{}, err
	}
	var nodes []string
	for _, n := range strings.Split(gw, ",") {
		if n = strings.TrimSpace(n); n != "" {
			nodes = append(nodes, n)
		}
	}
	if len(nodes) == 0 {
		return Rule{}, errors.New("empty gateway")
	}
	mode := Pin
	if len(nodes) > 1 {
		mode = Balance
	}
	return ParseRule("0.0.0.0/0 " + mode + " " + strings.Join(nodes, " "))
}

// Candidate is a node that can carry traffic for a destination.
type Candidate struct {
	Name string
	// Spec is the length of the network it exports that contains the
	// destination: nodes exporting the more specific network come first
	// when no rule orders them.
	Spec int
	// Backup: the node offers the network as a backup: after the others
	// of the same Spec.
	Backup bool
	Up     bool
	// Settled: up long enough to take clients back after it was down
	// (failback hold). A node never seen down is settled once up.
	Settled bool
	// Self is this node (the host's routes).
	Self bool
}

// Decision is where one client's traffic for a destination goes.
type Decision struct {
	Order  []string // the nodes the rules admit, in this client's order
	Chosen string   // "" = none: the traffic is dropped
	Rule   string   // the rule that decided ("" = default)
	Denied []string // candidates removed by deny rules
}

// Decide picks the exit for a destination among candidates. group are the
// client's group overrides, gateway this node's rules: the most specific
// rule wins, a group rule wins over a gateway rule for the same network.
// Deny rules of both always apply. key (the user name, or a routed host's
// bucket) spreads clients over balanced nodes: each keeps its node while it
// is up.
func Decide(dst netip.Prefix, cands []Candidate, group, gateway []Rule, key string) Decision {
	var d Decision
	var sel *Rule
	deny := map[string]bool{}
	pick := func(rules []Rule) {
		for i := range rules {
			r := &rules[i]
			if !r.Applies(dst) {
				continue
			}
			if r.Mode == Deny {
				for _, n := range r.Nodes {
					deny[strings.ToLower(n)] = true
				}
				continue
			}
			if sel == nil || r.specificity() > sel.specificity() {
				sel = r
			}
		}
	}
	pick(group)
	pick(gateway)
	byName := map[string]Candidate{}
	var allowed []Candidate
	for _, c := range cands {
		if deny[strings.ToLower(c.Name)] {
			d.Denied = append(d.Denied, c.Name)
			continue
		}
		byName[strings.ToLower(c.Name)] = c
		allowed = append(allowed, c)
	}
	var order []Candidate
	switch {
	case sel != nil:
		d.Rule = sel.String()
		var listed []Candidate
		for _, n := range sel.Nodes {
			if c, ok := byName[strings.ToLower(n)]; ok {
				listed = append(listed, c)
			}
		}
		if sel.Mode == Balance {
			listed = rendezvous(listed, key)
		}
		order = listed
	case dst.Bits() == 0:
		// The internet without a rule: this host's own default route.
		for _, c := range allowed {
			if c.Self {
				order = append(order, c)
			}
		}
	default:
		// The nodes exporting the most specific network, balanced, those
		// offering it as a backup after the others; then the less
		// specific ones.
		sort.SliceStable(allowed, func(i, j int) bool {
			if allowed[i].Spec != allowed[j].Spec {
				return allowed[i].Spec > allowed[j].Spec
			}
			return !allowed[i].Backup && allowed[j].Backup
		})
		for i := 0; i < len(allowed); {
			j := i
			for j < len(allowed) && allowed[j].Spec == allowed[i].Spec && allowed[j].Backup == allowed[i].Backup {
				j++
			}
			// This node first: its own networks stay here.
			var others []Candidate
			for _, c := range allowed[i:j] {
				if c.Self {
					order = append(order, c)
				} else {
					others = append(others, c)
				}
			}
			order = append(order, rendezvous(others, key)...)
			i = j
		}
	}
	for _, c := range order {
		d.Order = append(d.Order, c.Name)
	}
	for _, c := range order {
		if c.Up && c.Settled {
			d.Chosen = c.Name
			return d
		}
	}
	for _, c := range order {
		if c.Up {
			d.Chosen = c.Name
			return d
		}
	}
	return d
}

// rendezvous orders candidates by their score for key (highest random
// weight): adding or losing a node moves only the clients of that node.
func rendezvous(cs []Candidate, key string) []Candidate {
	out := append([]Candidate(nil), cs...)
	score := func(name string) uint64 {
		h := sha256.Sum256([]byte(key + "\x00" + strings.ToLower(name)))
		return binary.BigEndian.Uint64(h[:8])
	}
	sort.SliceStable(out, func(i, j int) bool { return score(out[i].Name) > score(out[j].Name) })
	return out
}

// mergeRules merges the exit rules of several groups (a login without
// @group has all of them): deny rules add up; for one network the first
// rule in sorted order wins, with a warning.
func mergeRules(sets [][]Rule) ([]Rule, []string) {
	var out []Rule
	var warnings []string
	byNet := map[string][]Rule{}
	var nets []string
	for _, set := range sets {
		for _, r := range set {
			if r.Mode == Deny {
				dup := false
				for _, o := range out {
					dup = dup || o.String() == r.String()
				}
				if !dup {
					out = append(out, r)
				}
				continue
			}
			k := r.NetworkString()
			if byNet[k] == nil {
				nets = append(nets, k)
			}
			byNet[k] = append(byNet[k], r)
		}
	}
	for _, k := range nets {
		rs := byNet[k]
		sort.Slice(rs, func(i, j int) bool { return rs[i].String() < rs[j].String() })
		for _, r := range rs[1:] {
			if r.String() != rs[0].String() {
				warnings = append(warnings, fmt.Sprintf("conflicting exit rules for %s, using %q", k, rs[0].String()))
				break
			}
		}
		out = append(out, rs[0])
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out, warnings
}
