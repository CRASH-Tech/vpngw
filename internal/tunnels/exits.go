package tunnels

import (
	"maps"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"vpngw/internal/config"
	"vpngw/internal/mesh"
	"vpngw/internal/policy"
)

// Exits: where the traffic for a destination leaves the mesh.
//
// A network several nodes offer: this host (its own networks stay here, see
// the firewall's host_nets, but those it marks backup); then the node
// exporting the more specific network; then the nodes without the backup
// mark, nearest first (path cost: round-trip time and loss); then the
// backup ones, this host first, then nearest first. The internet leaves through this host, unless the client
// has a vpnGateway: the nearest of its nodes that is up; none up: the
// nearest internet exit in another country than this node's (GeoIP, as on
// the map), never this node; none, or the countries unknown: dropped.
//
// The choice sticks while its node is up, so connections are not moved
// when round-trip times change; a node ranking higher (a preferred one
// that came back) takes over once it has been up for config.FailbackHold.

// Hop is where a client's traffic for one destination goes.
type Hop struct {
	Prefix netip.Prefix
	Node   string // the exit node chosen ("" = none)
	Dev    string // its interface (a remote node)
	Host   bool   // this node: the host's routes
	// NextHop is a vpnGateway that names no node: an IPv4 next hop or an
	// interface of this host.
	NextHop string
	Drop    bool // no usable exit: dropped, never sent elsewhere
	// Fallback: the vpnGateway's nodes are all down, the nearest internet
	// exit in another country carries it.
	Fallback bool
	Order    []string // the candidates, best first
	Overlay  bool     // a node's overlay address
}

// Candidate is a way out for one destination.
type Candidate struct {
	Name string
	// Spec is the length of its export containing the destination (-1:
	// none, this host's default route).
	Spec    int
	Backup  bool // it offers the network as a backup
	Listed  bool // named by the client's vpnGateway
	Self    bool // this node: the host's routes
	Hop     bool // an interface or next hop of this host (vpnGateway)
	Up      bool
	Settled bool // up long enough to take clients back (failback hold)
	Cost    int  // path cost from this node; 0 here
}

// better orders candidates: the client's vpnGateway, this host (unless it
// offers the network as a backup), the more specific network, without
// backup, this host's backup, then the nearest.
func better(a, b Candidate) bool {
	if t := tierCmp(a, b); t != 0 {
		return t < 0
	}
	if a.Cost != b.Cost {
		return a.Cost < b.Cost
	}
	return strings.ToLower(a.Name) < strings.ToLower(b.Name)
}

// tierCmp compares what ranks candidates apart from their distance: < 0
// when a ranks higher.
func tierCmp(a, b Candidate) int {
	switch {
	case a.Listed != b.Listed:
		return boolCmp(a.Listed)
	case a.own() != b.own():
		return boolCmp(a.own())
	case a.Spec != b.Spec:
		if a.Spec > b.Spec {
			return -1
		}
		return 1
	case a.Backup != b.Backup:
		return boolCmp(!a.Backup)
	case a.Self != b.Self:
		return boolCmp(a.Self)
	}
	return 0
}

// own: this host, for a network it does not leave to other nodes.
func (c Candidate) own() bool { return c.Self && !c.Backup }

func boolCmp(first bool) int {
	if first {
		return -1
	}
	return 1
}

// exitChoices are the exits in use, by destination and vpnGateway.
type exitChoices struct {
	mu sync.Mutex
	m  map[string]exitChoice
}

type exitChoice struct {
	name string
	at   time.Time // when it was made
}

// choiceGrace: a choice younger than this still moves to a nearer node of
// the same rank (round-trip times are measured only after links come up).
const choiceGrace = 30 * time.Second

// Planner decides exits from one snapshot of the mesh.
type Planner struct {
	self    string
	nodes   []mesh.NodeStatus // other nodes with an interface
	own     []netip.Prefix    // this node's exports
	yields  []netip.Prefix    // those of them it uses itself only as a backup
	settled map[string]bool   // lower-case name → may take clients (back)
	base    []netip.Prefix    // destinations for every client
	hopUp   func(string) bool // a next hop or interface is usable
	choices *exitChoices      // nil: nothing sticks (tests)
	changed func()            // a choice changed or settles later
	country map[string]string // lower-case name → country code (GeoIP)
}

// countryCache keeps the nodes' countries for a while: where a node is
// seen from changes rarely, and working it out reads the links.
type countryCache struct {
	mu sync.Mutex
	at time.Time
	m  map[string]string
}

const countryTTL = 30 * time.Second

// nodeCountries are the nodes' countries, this one's included, by
// lower-case name: of the address each is seen from, as on the map. A
// change makes the exits be decided again.
func (m *Manager) nodeCountries(nodes []mesh.NodeStatus) map[string]string {
	if m.countries != nil {
		return m.countries()
	}
	m.cc.mu.Lock()
	if m.cc.m != nil && time.Since(m.cc.at) < countryTTL {
		defer m.cc.mu.Unlock()
		return m.cc.m
	}
	m.cc.mu.Unlock()
	m.mu.Lock()
	n := m.node
	m.mu.Unlock()
	peers := m.peerStatuses(n)
	out := map[string]string{}
	for _, s := range nodes {
		if cc := m.Geo.CountryOf(m.seenFrom(s, nodes, peers)); cc != "" {
			out[strings.ToLower(s.Name)] = cc
		}
	}
	m.cc.mu.Lock()
	moved := m.cc.m != nil && !maps.Equal(m.cc.m, out)
	m.cc.m, m.cc.at = out, time.Now()
	m.cc.mu.Unlock()
	if moved {
		m.changed()
	}
	return out
}

// availState follows a node's reachability for the failback hold.
type availState struct {
	up       bool
	wasUp    bool // reachable before: coming back starts the hold
	returned bool
	upAt     time.Time
}

func (m *Manager) failbackHold() time.Duration {
	if m.hold > 0 {
		return m.hold
	}
	return config.FailbackHold
}

// observe updates the nodes' reachability history and returns which nodes
// may take clients: reachable, and either never lost or back for the
// failback hold.
func (m *Manager) observe(nodes []mesh.NodeStatus) map[string]bool {
	hold := m.failbackHold()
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
			if st.returned {
				time.AfterFunc(hold+time.Second, m.changed)
			}
		case !s.Reachable && st.up:
			st.up = false
		}
		out[k] = st.up && (!st.returned || now.Sub(st.upAt) >= hold)
	}
	return out
}

// changed tells the firewall to look at the exits again (not from within
// the planner's caller: it may hold the firewall's lock).
func (m *Manager) changed() {
	if m.OnChange != nil {
		go m.OnChange()
	}
}

// Planner takes a snapshot of the mesh to decide exits with.
func (m *Manager) Planner() *Planner {
	all := m.Nodes()
	p := &Planner{self: m.SiteName(), own: m.Exports(), yields: m.yields(), settled: m.observe(all), hopUp: hopUsable,
		choices: &m.choices, changed: m.changed, country: m.nodeCountries(all)}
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

// specBackup is spec for a node's exports, and whether the export it is for
// is one of its backups (only when none without the mark is as specific).
func specBackup(exports, backups []netip.Prefix, dst netip.Prefix) (int, bool) {
	var plain, backup []netip.Prefix
	for _, e := range exports {
		if slices.Contains(backups, e) {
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

// abroad reports whether node name is known to be in another country than
// this node.
func (p *Planner) abroad(name string) bool {
	here, there := p.country[strings.ToLower(p.self)], p.country[strings.ToLower(name)]
	return here != "" && there != "" && !strings.EqualFold(here, there)
}

// node finds a node by name or interface.
func (p *Planner) node(name string) (mesh.NodeStatus, bool) {
	for _, s := range p.nodes {
		if strings.EqualFold(s.Name, name) || strings.EqualFold(s.Iface, name) {
			return s, true
		}
	}
	return mesh.NodeStatus{}, false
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

// candidates returns who can carry traffic to dst for a client with this
// vpnGateway, best first.
func (p *Planner) candidates(dst netip.Prefix, gateway string) []Candidate {
	var out []Candidate
	listed := map[string]bool{}
	internet := dst.Bits() == 0
	if internet {
		for _, n := range policy.GatewayNodes(gateway) {
			listed[strings.ToLower(n)] = true
		}
	}
	for _, s := range p.nodes {
		sp, backup := specBackup(s.Exports, s.Backup, dst)
		if sp < 0 {
			continue
		}
		c := Candidate{Name: s.Name, Spec: sp, Backup: backup, Up: s.Reachable, Settled: p.settled[strings.ToLower(s.Name)],
			Cost: s.Cost, Listed: listed[strings.ToLower(s.Name)] || listed[strings.ToLower(s.Iface)]}
		if internet && len(listed) == 0 {
			continue // the internet without vpnGateway: this host's
		}
		if internet && !c.Listed && !p.abroad(s.Name) {
			continue // a fallback only in another country
		}
		out = append(out, c)
	}
	// This node: its own networks (one marked backup only after the nodes
	// offering it without the mark), the internet (its default route; with a
	// vpnGateway only when it names it: never a fallback, it is where the
	// client is).
	sp, backup := specBackup(p.own, p.yields, dst)
	switch {
	case internet && len(listed) > 0:
		if listed[strings.ToLower(p.self)] {
			out = append(out, Candidate{Name: p.self, Spec: 0, Self: true, Up: true, Settled: true, Listed: true})
		}
	case internet || sp >= 0:
		out = append(out, Candidate{Name: p.self, Spec: sp, Backup: backup, Self: true, Up: true, Settled: true})
	}
	// A vpnGateway may name an interface or a next hop instead of a node.
	if internet {
		for _, n := range policy.GatewayNodes(gateway) {
			if _, ok := p.node(n); ok || p.isSelf(n) {
				continue
			}
			if _, known := p.nodeKnown(n); known {
				continue // a node without its interface yet: not usable
			}
			up := p.hopUp(n)
			out = append(out, Candidate{Name: n, Hop: true, Listed: true, Up: up, Settled: up})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return better(out[i], out[j]) })
	return out
}

// choose picks the exit among candidates (best first) for traffic to dst
// of clients with this vpnGateway: the one in use while it is up, unless a
// higher ranking one has settled. A new choice takes the highest ranking
// node that is up, one that has settled if its rank has one: a node back
// within its hold beats a lower rank when the one in use is gone.
func (p *Planner) choose(dst netip.Prefix, gateway string, cands []Candidate) (Candidate, bool) {
	top, settled := -1, -1
	for i, c := range cands {
		if !c.Up {
			continue
		}
		if top < 0 {
			top = i
		}
		if c.Settled && settled < 0 {
			settled = i
		}
	}
	best := top
	if top >= 0 && !cands[top].Settled && settled >= 0 && tierCmp(cands[settled], cands[top]) == 0 {
		best = settled
	}
	if p.choices == nil {
		if best < 0 {
			return Candidate{}, false
		}
		return cands[best], true
	}
	key := dst.String() + "|" + strings.ToLower(strings.Join(policy.GatewayNodes(gateway), ","))
	now := time.Now()
	ch := p.choices
	ch.mu.Lock()
	defer ch.mu.Unlock()
	if ch.m == nil {
		ch.m = map[string]exitChoice{}
	}
	cur, had := ch.m[key]
	pick := best
	if had {
		i := slices.IndexFunc(cands, func(c Candidate) bool { return strings.EqualFold(c.Name, cur.name) })
		switch {
		case i < 0 || !cands[i].Up:
			// Its node is gone: the best one now.
		case settled >= 0 && tierCmp(cands[settled], cands[i]) < 0:
			// A higher ranking node is back for the failback hold.
			pick = settled
		case now.Sub(cur.at) < choiceGrace:
			// Young: still the nearest of its rank (never past the hold).
			pick = i
			for j, c := range cands {
				if c.Up && (c.Settled || j == i) && tierCmp(c, cands[i]) == 0 {
					pick = j
					break
				}
			}
		default:
			pick = i
		}
	}
	if pick < 0 {
		if had {
			delete(ch.m, key)
			p.changed()
		}
		return Candidate{}, false
	}
	c := cands[pick]
	if !had || !strings.EqualFold(cur.name, c.Name) {
		at := now
		if had && now.Sub(cur.at) < choiceGrace {
			at = cur.at // moved within the grace: it ends as it would have
		}
		ch.m[key] = exitChoice{name: c.Name, at: at}
		p.changed()
		if !had {
			time.AfterFunc(choiceGrace+time.Second, p.changed)
		}
	}
	return c, true
}

// Plan decides every destination for a client with this vpnGateway ("" =
// none). Nodes' overlay addresses come last.
func (p *Planner) Plan(gateway string) []Hop {
	var out []Hop
	for _, dst := range p.base {
		cands := p.candidates(dst, gateway)
		if dst.Bits() > 0 && !slices.ContainsFunc(cands, func(c Candidate) bool { return !c.Self || c.Spec >= 0 }) {
			continue // nobody offers it: not the mesh's business
		}
		h := Hop{Prefix: dst}
		for _, c := range cands {
			h.Order = append(h.Order, c.Name)
		}
		c, ok := p.choose(dst, gateway, cands)
		switch {
		case !ok:
			h.Drop = true
			if len(cands) > 0 {
				h.Node = cands[0].Name
			}
		case c.Self:
			h.Host, h.Node = true, p.self
		case c.Hop:
			h.NextHop = c.Name
		default:
			s, _ := p.node(c.Name)
			h.Node, h.Dev = s.Name, s.Iface
		}
		h.Fallback = ok && dst.Bits() == 0 && gateway != "" && !c.Listed
		out = append(out, h)
	}
	for _, s := range p.nodes {
		if s.Addr.IsValid() {
			out = append(out, Hop{Prefix: netip.PrefixFrom(s.Addr, 32), Node: s.Name, Dev: s.Iface, Overlay: true})
		}
	}
	return out
}

// Exit describes a destination for the panel: its candidates and the one
// in use, for clients without vpnGateway.
type Exit struct {
	Prefix     netip.Prefix
	Candidates []Candidate
	Hop        Hop
}

// Exits describes the destinations for clients without vpnGateway.
func (p *Planner) Exits() []Exit {
	var out []Exit
	for _, h := range p.Plan("") {
		if h.Overlay {
			continue
		}
		out = append(out, Exit{Prefix: h.Prefix, Hop: h, Candidates: p.candidates(h.Prefix, "")})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if (out[i].Prefix.Bits() == 0) != (out[j].Prefix.Bits() == 0) {
			return out[i].Prefix.Bits() == 0
		}
		return out[i].Prefix.String() < out[j].Prefix.String()
	})
	return out
}

// GatewayProblems lists names of a vpnGateway value that cannot carry the
// internet from this node: no node of the mesh, interface or next hop by
// that name, or a node that is no internet exit.
func (p *Planner) GatewayProblems(gateway string) []string {
	var out []string
	for _, n := range policy.GatewayNodes(gateway) {
		switch name, known := p.nodeKnown(n); {
		case p.isSelf(n):
		case known:
			if s, ok := p.node(name); ok && spec(s.Exports, netip.MustParsePrefix("0.0.0.0/0")) < 0 {
				out = append(out, n+" is no internet exit (its TUNNEL_EXPORTS has no 0.0.0.0/0)")
			}
		case !p.hopUp(n):
			out = append(out, "no node, interface or next hop "+n)
		}
	}
	return out
}
