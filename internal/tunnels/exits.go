package tunnels

import (
	"net"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"vpngw/internal/mesh"
	"vpngw/internal/policy"
)

// Hop is where a client's traffic for one destination goes.
type Hop struct {
	Prefix netip.Prefix
	Node   string // the exit node chosen ("" = none)
	Dev    string // its interface (a remote node)
	Host   bool   // this node: the host's routes
	// NextHop is a vpnGateway that names no node: an IPv4 next hop or an
	// interface of this host.
	NextHop string
	Drop    bool     // no usable exit: dropped, never sent elsewhere
	Rule    string   // the rule that decided ("" = default)
	Order   []string // the nodes the rules admit, in this client's order
	Denied  []string // nodes deny rules removed
	Overlay bool     // a node's overlay address (not subject to rules)
}

// Planner decides exits from one snapshot of the mesh.
type Planner struct {
	self    string
	nodes   []mesh.NodeStatus // other nodes with an interface
	own     []netip.Prefix    // this node's exports
	rules   []policy.Rule     // TUNNEL_POLICY
	settled map[string]bool   // lower-case name → may take clients (back)
	base    []netip.Prefix    // destinations for every client
	hopUp   func(string) bool // a next hop or interface is usable
}

// Rules returns the gateway rules (TUNNEL_POLICY).
func (m *Manager) Rules() []policy.Rule {
	rs, _ := policy.ParseRules(m.Cfg.Str("TUNNEL_POLICY")) // validated when set
	return rs
}

// availState follows a node's reachability for the failback hold.
type availState struct {
	up       bool
	wasUp    bool // reachable before: coming back starts the hold
	returned bool
	upAt     time.Time
}

// observe updates the nodes' reachability history and returns which nodes
// may take clients: reachable, and either never lost or back for
// TUNNEL_FAILBACK_HOLD.
func (m *Manager) observe(nodes []mesh.NodeStatus) map[string]bool {
	hold := m.Cfg.Dur("TUNNEL_FAILBACK_HOLD")
	now := time.Now()
	m.amu.Lock()
	defer m.amu.Unlock()
	if m.avail == nil {
		m.avail = map[string]*availState{}
	}
	out := map[string]bool{}
	for _, s := range nodes {
		if s.Self {
			continue
		}
		k := strings.ToLower(s.Name)
		st := m.avail[k]
		if st == nil {
			st = &availState{}
			m.avail[k] = st
		}
		switch {
		case s.Reachable && !st.up:
			st.up, st.upAt = true, now
			st.returned = st.wasUp
			st.wasUp = true
			if st.returned && hold > 0 {
				time.AfterFunc(hold+time.Second, func() {
					if m.OnChange != nil {
						m.OnChange()
					}
				})
			}
		case !s.Reachable && st.up:
			st.up = false
		}
		out[k] = st.up && (!st.returned || now.Sub(st.upAt) >= hold)
	}
	return out
}

// Planner takes a snapshot of the mesh to decide exits with.
func (m *Manager) Planner() *Planner {
	all := m.Nodes()
	p := &Planner{self: m.SiteName(), own: m.Exports(), rules: m.Rules(), settled: m.observe(all), hopUp: hopUsable}
	for _, s := range all {
		if !s.Self && s.Iface != "" {
			p.nodes = append(p.nodes, s)
		}
	}
	seen := map[netip.Prefix]bool{}
	add := func(pfx netip.Prefix) {
		if !seen[pfx] {
			seen[pfx] = true
			p.base = append(p.base, pfx)
		}
	}
	add(netip.MustParsePrefix("0.0.0.0/0"))
	for _, e := range p.own {
		if e.Bits() > 0 {
			add(e)
		}
	}
	for _, s := range p.nodes {
		for _, e := range s.Exports {
			if e.Bits() > 0 {
				add(e)
			}
		}
	}
	for _, r := range p.rules {
		if !r.All() && r.Network.Bits() > 0 {
			add(r.Network)
		}
	}
	return p
}

// hopUsable reports whether a vpnGateway naming no node can carry
// traffic: an IPv4 next hop, or an interface that exists.
func hopUsable(name string) bool {
	if _, err := netip.ParseAddr(name); err == nil {
		return true
	}
	_, err := net.InterfaceByName(name)
	return err == nil
}

// isPrivate reports whether a network lies in the private ranges an exit's
// 0.0.0.0/0 does not give.
func isPrivate(p netip.Prefix) bool {
	for _, q := range privateNets {
		if q.Overlaps(p) {
			return true
		}
	}
	return false
}

// spec returns the length of the longest export containing dst, or -1.
// An exit's 0.0.0.0/0 contains the internet only.
func spec(exports []netip.Prefix, dst netip.Prefix) int {
	best := -1
	for _, e := range exports {
		switch {
		case e.Bits() == 0:
			if (dst.Bits() == 0 || !isPrivate(dst)) && best < 0 {
				best = 0
			}
		case dst.Bits() > 0 && e.Bits() <= dst.Bits() && e.Contains(dst.Addr()):
			if e.Bits() > best {
				best = e.Bits()
			}
		}
	}
	return best
}

// specBackup is spec for a node, and whether the export it is for is a
// backup one (only when no export without the mark is as specific).
func specBackup(s mesh.NodeStatus, dst netip.Prefix) (int, bool) {
	var plain, backup []netip.Prefix
	for _, e := range s.Exports {
		if slices.Contains(s.Backup, e) {
			backup = append(backup, e)
		} else {
			plain = append(plain, e)
		}
	}
	sp, sb := spec(plain, dst), spec(backup, dst)
	if sb > sp {
		return sb, true
	}
	return sp, false
}

func (p *Planner) isSelf(name string) bool { return strings.EqualFold(name, p.self) }

// node finds a node by name or interface.
func (p *Planner) node(name string) (mesh.NodeStatus, bool) {
	for _, s := range p.nodes {
		if strings.EqualFold(s.Name, name) || strings.EqualFold(s.Iface, name) {
			return s, true
		}
	}
	return mesh.NodeStatus{}, false
}

// candidates returns who can carry traffic to dst for a client with these
// group rules, and the next hops among them.
func (p *Planner) candidates(dst netip.Prefix, group []policy.Rule) ([]policy.Candidate, map[string]bool) {
	var out []policy.Candidate
	for _, s := range p.nodes {
		if sp, backup := specBackup(s, dst); sp >= 0 {
			out = append(out, policy.Candidate{Name: s.Name, Spec: sp, Backup: backup, Up: s.Reachable, Settled: p.settled[strings.ToLower(s.Name)]})
		}
	}
	// This node: for the internet and its own networks, or where a rule
	// names it (the host's routes).
	named := map[string]bool{}
	for _, rs := range [][]policy.Rule{group, p.rules} {
		for _, r := range rs {
			if r.Mode != policy.Deny && r.Applies(dst) {
				for _, n := range r.Nodes {
					named[strings.ToLower(n)] = true
				}
			}
		}
	}
	if sp := spec(p.own, dst); sp >= 0 || dst.Bits() == 0 || named[strings.ToLower(p.self)] {
		out = append(out, policy.Candidate{Name: p.self, Spec: sp, Up: true, Settled: true, Self: true})
	}
	// A vpnGateway may name an interface or a next hop instead of a node.
	hops := map[string]bool{}
	if dst.Bits() == 0 {
		names := make([]string, 0, len(named))
		for n := range named {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			if _, ok := p.node(n); ok || p.isSelf(n) {
				continue
			}
			if _, known := p.nodeKnown(n); known {
				continue // a node without its interface yet: dropped
			}
			hops[n] = true
			up := p.hopUp(n)
			out = append(out, policy.Candidate{Name: n, Up: up, Settled: up})
		}
	}
	return out, hops
}

// nodeKnown reports whether a name is a node of the mesh (with or without
// interface): such names are never taken for interfaces of this host.
func (p *Planner) nodeKnown(name string) (string, bool) {
	for _, s := range p.nodes {
		if strings.EqualFold(s.Name, name) {
			return s.Name, true
		}
	}
	return "", false
}

// Destinations returns the networks a client with these group rules gets
// routes for: 0.0.0.0/0 first, then the networks of the mesh and of the
// rules (where some node offers them).
func (p *Planner) Destinations(group []policy.Rule) []netip.Prefix {
	out := append([]netip.Prefix(nil), p.base...)
	seen := map[netip.Prefix]bool{}
	for _, d := range out {
		seen[d] = true
	}
	for _, r := range group {
		if !r.All() && r.Network.Bits() > 0 && !seen[r.Network] {
			seen[r.Network] = true
			out = append(out, r.Network)
		}
	}
	return out
}

// Plan decides every destination for a client: key spreads clients over
// balanced nodes (the user name; for routed hosts their bucket), group are
// the client's group rules (vpnPolicy, vpnGateway). Nodes' overlay
// addresses come last.
func (p *Planner) Plan(key string, group []policy.Rule) []Hop {
	var out []Hop
	for _, dst := range p.Destinations(group) {
		cands, hops := p.candidates(dst, group)
		if dst.Bits() > 0 {
			usable := false
			for _, c := range cands {
				usable = usable || !c.Self || c.Spec >= 0
			}
			if !usable {
				continue // nobody offers it: not the mesh's business
			}
		}
		d := policy.Decide(dst, cands, group, p.rules, key)
		h := Hop{Prefix: dst, Rule: d.Rule, Order: d.Order, Denied: d.Denied}
		switch {
		case d.Chosen == "":
			h.Drop = true
			if len(d.Order) > 0 {
				h.Node = d.Order[0]
			}
		case p.isSelf(d.Chosen):
			h.Host, h.Node = true, p.self
		case hops[strings.ToLower(d.Chosen)]:
			h.NextHop = d.Chosen
		default:
			s, _ := p.node(d.Chosen)
			h.Node, h.Dev = s.Name, s.Iface
		}
		out = append(out, h)
	}
	for _, s := range p.nodes {
		if s.Addr.IsValid() {
			out = append(out, Hop{Prefix: netip.PrefixFrom(s.Addr, 32), Node: s.Name, Dev: s.Iface, Overlay: true})
		}
	}
	return out
}

// Exit describes a destination for the panel: the rule for it and its
// candidates, without a particular client.
type Exit struct {
	Prefix     netip.Prefix
	Rule       string
	Mode       string // pin, failover, balance; "" = default
	Candidates []ExitNode
	Others     []string // nodes offering it that the rule leaves out
	Hop        Hop      // for a client without group rules (the first of a balance)
}

// ExitNode is a candidate exit as the panel shows it.
type ExitNode struct {
	Name    string
	Self    bool
	Up      bool
	Settled bool
	Hop     bool // an interface or next hop of this host
	Backup  bool // it offers the network as a backup
}

// Exits describes the destinations under the gateway rules.
func (p *Planner) Exits() []Exit {
	var out []Exit
	for _, h := range p.Plan("", nil) {
		if h.Overlay {
			continue
		}
		cands, hops := p.candidates(h.Prefix, nil)
		e := Exit{Prefix: h.Prefix, Rule: h.Rule, Hop: h}
		if h.Rule != "" {
			if r, err := policy.ParseRule(h.Rule); err == nil {
				e.Mode = r.Mode
			}
		}
		in := map[string]bool{}
		for _, n := range h.Order {
			in[strings.ToLower(n)] = true
		}
		byName := map[string]policy.Candidate{}
		for _, c := range cands {
			byName[strings.ToLower(c.Name)] = c
			if !in[strings.ToLower(c.Name)] && !c.Self {
				e.Others = append(e.Others, c.Name)
			}
		}
		for _, n := range h.Order {
			c := byName[strings.ToLower(n)]
			e.Candidates = append(e.Candidates, ExitNode{Name: n, Self: c.Self, Up: c.Up, Settled: c.Settled, Hop: hops[strings.ToLower(n)], Backup: c.Backup})
		}
		out = append(out, e)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if (out[i].Prefix.Bits() == 0) != (out[j].Prefix.Bits() == 0) {
			return out[i].Prefix.Bits() == 0
		}
		return out[i].Prefix.String() < out[j].Prefix.String()
	})
	return out
}

// RuleProblems lists rules naming nodes this node does not know, or
// networks nobody offers.
func (p *Planner) RuleProblems(rules []policy.Rule) []string {
	var out []string
	for _, r := range rules {
		for _, n := range r.Nodes {
			if _, ok := p.nodeKnown(n); ok || p.isSelf(n) {
				continue
			}
			if r.Mode != policy.Deny && !r.All() && r.Network.Bits() == 0 && p.hopUp(n) {
				continue // an interface or next hop of this host
			}
			out = append(out, r.String()+": no node "+n+" in the mesh")
		}
		if r.All() || r.Network.Bits() == 0 || r.Mode == policy.Deny {
			continue
		}
		offered := false
		for _, s := range p.nodes {
			offered = offered || spec(s.Exports, r.Network) >= 0
		}
		if !offered && spec(p.own, r.Network) < 0 {
			out = append(out, r.String()+": no node offers "+r.Network.String()+" to this one")
		}
	}
	return out
}
