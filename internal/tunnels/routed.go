package tunnels

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"vpngw/internal/mesh"
)

// Routed sources (ROUTED_SOURCES): sources that reach this node's networks
// with their own addresses. Every node announces in its record its VPN
// pools in use, the hosts routed through it and the sources it takes
// untranslated; the other nodes skip their NAT towards it for those. Here
// each listed range another node announces is routed into that node's
// interface, so the host and its LAN reach it there (replies to the
// sources' connections follow their conntrack mark anyway).

// Sources returns what this node announces besides its exports.
func (m *Manager) Sources() mesh.Sources {
	var pools []netip.Prefix
	if m.Pools != nil {
		pools = m.Pools()
	}
	return mesh.Sources{Pools: pools, Transit: m.Cfg.TransitSources(), Routed: m.Cfg.RoutedSources()}
}

// ApplySources gives the running node the current sources (after the pools
// in use, TUNNEL_TRANSIT_SOURCES or ROUTED_SOURCES changed) and brings
// routing in line.
func (m *Manager) ApplySources() {
	m.mu.Lock()
	n := m.node
	m.mu.Unlock()
	if n != nil {
		n.SetSources(m.Sources())
	}
	if m.OnChange != nil {
		go m.OnChange()
	}
}

// announcer is a range a node announces as a source of traffic.
type announcer struct {
	node   string
	iface  string // "" for this node
	self   bool
	prefix netip.Prefix
	kind   string // "VPN pool" or "routed hosts"
}

// announcers lists the source ranges of every node, this one first.
func (m *Manager) announcers() []announcer {
	nodes := m.Nodes()
	if nodes == nil {
		nodes = []mesh.NodeStatus{{Name: m.SiteName(), Self: true, Sources: m.Sources()}}
	}
	var out []announcer
	for _, n := range nodes {
		for _, p := range n.Sources.Pools {
			out = append(out, announcer{node: n.Name, iface: n.Iface, self: n.Self, prefix: p, kind: "VPN pool"})
		}
		for _, p := range n.Sources.Transit {
			out = append(out, announcer{node: n.Name, iface: n.Iface, self: n.Self, prefix: p, kind: "routed hosts"})
		}
	}
	return out
}

// SourceRoute routes a listed source range into the interface of the node
// it comes from.
type SourceRoute struct {
	Prefix netip.Prefix
	Dev    string
	Node   string
}

// routedPlan works out the routes for the listed sources and their
// problems.
func (m *Manager) routedPlan() ([]SourceRoute, []string) {
	listed := m.Cfg.RoutedSources()
	if len(listed) == 0 {
		return nil, nil
	}
	all := m.announcers()
	var routes []SourceRoute
	var problems []string
	seen := map[string]bool{}
	problem := func(s string) {
		if !seen[s] {
			seen[s] = true
			problems = append(problems, s)
		}
	}
	for _, l := range listed {
		var in []announcer
		for _, a := range all {
			if a.prefix.Overlaps(l) {
				in = append(in, a)
			}
		}
		if len(in) == 0 {
			problem(fmt.Sprintf("ROUTED_SOURCES %s: no node announces it as its VPN pool or routed hosts (a typo, or a group pool without sessions now)", l))
			continue
		}
		var clashing []announcer
		for i, a := range in {
			clash := false
			for j, b := range in {
				if i != j && a.node != b.node && a.prefix.Overlaps(b.prefix) {
					clash = true
				}
			}
			if clash {
				clashing = append(clashing, a)
				continue
			}
			if a.self || a.iface == "" {
				continue
			}
			p := a.prefix
			if l.Bits() > p.Bits() {
				p = l // only part of the node's range is listed
			}
			routes = append(routes, SourceRoute{Prefix: p.Masked(), Dev: a.iface, Node: a.node})
		}
		if len(clashing) > 0 {
			problem(fmt.Sprintf("ROUTED_SOURCES %s: several nodes announce the same addresses (%s): the LAN can route them to one place only, so their traffic is ambiguous here. Give the nodes different ranges.",
				l, describeClash(clashing)))
		}
	}
	sort.Slice(routes, func(i, j int) bool { return routes[i].Prefix.String() < routes[j].Prefix.String() })
	return dedupRoutes(routes), problems
}

// describeClash lists announcers by range: "10.250.0.0/18: VPN pool of a,
// b".
func describeClash(as []announcer) string {
	type key struct {
		p    netip.Prefix
		kind string
	}
	nodes := map[key][]string{}
	var keys []key
	for _, a := range as {
		k := key{a.prefix, a.kind}
		if nodes[k] == nil {
			keys = append(keys, k)
		}
		nodes[k] = append(nodes[k], a.node)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].p != keys[j].p {
			return keys[i].p.String() < keys[j].p.String()
		}
		return keys[i].kind < keys[j].kind
	})
	var parts []string
	for _, k := range keys {
		ns := nodes[k]
		sort.Strings(ns)
		parts = append(parts, fmt.Sprintf("%s: %s of %s", k.p, k.kind, strings.Join(ns, ", ")))
	}
	return strings.Join(parts, "; ")
}

func dedupRoutes(rs []SourceRoute) []SourceRoute {
	var out []SourceRoute
	for i, r := range rs {
		if i > 0 && rs[i-1].Prefix == r.Prefix && rs[i-1].Dev == r.Dev {
			continue
		}
		out = append(out, r)
	}
	return out
}

// SourceRoutes returns the routes of the listed sources other nodes
// announce: each into that node's interface.
func (m *Manager) SourceRoutes() []SourceRoute {
	r, _ := m.routedPlan()
	return r
}

// RoutedProblems returns what is wrong with ROUTED_SOURCES: ranges no node
// announces, ranges several nodes announce.
func (m *Manager) RoutedProblems() []string {
	_, p := m.routedPlan()
	return p
}

// LANRoute is what a LAN router needs so the listed sources' replies come
// back: route Sources via Via (this host's address on Dev, towards Networks).
type LANRoute struct {
	Sources  []netip.Prefix
	Via      netip.Addr
	Dev      string
	Networks []netip.Prefix
}

// LANRoutes tells, for each interface this node's networks are on, the
// route its LAN routers need for the listed sources. hostSource finds the
// host's interface and address towards an address.
func (m *Manager) LANRoutes(hostSource func(netip.Addr) (string, netip.Addr)) []LANRoute {
	listed := m.Cfg.RoutedSources()
	if len(listed) == 0 || hostSource == nil {
		return nil
	}
	nets := append(m.Cfg.LocalNetworks(), m.LocalNetworks()...)
	byVia := map[netip.Addr]*LANRoute{}
	var order []netip.Addr
	for _, n := range nets {
		// The network's own address: its first host may be this host
		// (then the answer is lo).
		dev, src := hostSource(n.Addr())
		if !src.IsValid() || dev == "lo" || strings.HasPrefix(dev, "gp-") {
			continue
		}
		r := byVia[src]
		if r == nil {
			r = &LANRoute{Sources: listed, Via: src, Dev: dev}
			byVia[src] = r
			order = append(order, src)
		}
		r.Networks = append(r.Networks, n)
	}
	var out []LANRoute
	for _, v := range order {
		out = append(out, *byVia[v])
	}
	return out
}
