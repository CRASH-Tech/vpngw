package tunnels

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"vpngw/internal/geoip"
	"vpngw/internal/mesh"
)

// The mesh map: every node this one knows, the links between them (from
// the nodes' records; this node's own links live), and what each node's
// exports mean here.

// MeshMap is the picture of the mesh as this node sees it.
type MeshMap struct {
	Self  string    `json:"self"` // this node's key
	Time  time.Time `json:"time"`
	Nodes []MapNode `json:"nodes"`
	Links []MapLink `json:"links"`
	// Geo: where the countries come from (nil: not looked up).
	Geo *geoip.Status `json:"geo,omitempty"`
}

// MapNode is a node of the map.
type MapNode struct {
	Key       string      `json:"key"`
	Name      string      `json:"name"`
	Addr      string      `json:"addr,omitempty"`
	Iface     string      `json:"iface,omitempty"`
	Version   string      `json:"version,omitempty"`
	Self      bool        `json:"self,omitempty"`
	Neighbor  bool        `json:"neighbor,omitempty"`
	Reachable bool        `json:"reachable"`
	Hops      int         `json:"hops,omitempty"`
	Path      []string    `json:"path,omitempty"` // node names on the way, it last
	Exit      bool        `json:"exit,omitempty"`
	AllowsUs  bool        `json:"allows_us"`
	Sessions  int         `json:"sessions"`
	Exports   []MapExport `json:"exports,omitempty"`
	Updated   time.Time   `json:"updated,omitempty"` // its record
	Rx        uint64      `json:"rx,omitempty"`      // end to end with this node
	Tx        uint64      `json:"tx,omitempty"`
	Pos       *MapPos     `json:"pos,omitempty"` // saved position
	// Where it is: how other nodes reach it (its endpoints), the address
	// it is seen from (by its neighbours, or its endpoint's name resolved
	// here) and that address's country, or the one set there by hand.
	Public     []string `json:"public,omitempty"`
	Seen       string   `json:"seen,omitempty"`
	Country    string   `json:"cc,omitempty"`
	CountrySet bool     `json:"cc_set,omitempty"`
	// What is behind it besides its exports: its VPN client ranges, its
	// routed hosts, and the sources it takes untranslated.
	Pools   []string `json:"pools,omitempty"`
	Transit []string `json:"transit,omitempty"`
	Routed  []string `json:"routed,omitempty"`
	// Its uplink's capacity, bit/s (TUNNEL_BANDWIDTH there); nil: not known.
	Bandwidth *MapBandwidth `json:"bw,omitempty"`
}

// MapBandwidth is an uplink's capacity in bit/s; 0: not known.
type MapBandwidth struct {
	Down uint64 `json:"down"`
	Up   uint64 `json:"up"`
}

// MapExport is a network a node offers and what it is for this node.
type MapExport struct {
	Prefix string `json:"prefix"`
	// Role: here (this node's own), active, balance (shares the clients),
	// backup, down, rule (the rule leaves it out), acl (its ACL does not
	// admit this node), host (this node uses its own routes for it).
	Role string `json:"role"`
	Rule string `json:"rule,omitempty"`
}

// MapLink is a link between two nodes.
type MapLink struct {
	A     string  `json:"a"` // keys, A < B
	B     string  `json:"b"`
	State string  `json:"state"`         // up, degraded, down
	RTT   float64 `json:"rtt,omitempty"` // ms
	Loss  float64 `json:"loss,omitempty"`
	MTU   int     `json:"mtu,omitempty"`
	Rate  float64 `json:"rate"` // bytes/s, both directions
	AB    float64 `json:"ab"`   // bytes/s from A to B
	BA    float64 `json:"ba"`   // bytes/s from B to A
	// The capacity each way, bit/s: the sender's uplink up against the
	// receiver's down, as far as they are known (0: not known).
	CapAB uint64 `json:"cap_ab,omitempty"`
	CapBA uint64 `json:"cap_ba,omitempty"`
	Own   bool   `json:"own,omitempty"` // a link of this node (live values)
	// Auto: made by itself (TUNNEL_AUTO_LINKS); one that has not come up
	// since the node started is left out: traffic goes another way.
	Auto bool `json:"auto,omitempty"`
}

// MapPos is a node's place on the map, saved by the operator.
type MapPos struct {
	X float64 `json:"x"`
	Y float64 `json:"y"`
}

type rateMeter struct {
	mu   sync.Mutex
	last map[string]rateSample
}

type rateSample struct {
	bytes uint64
	at    time.Time
	rate  float64
}

// rate turns a byte counter into bytes/s since the last different value.
func (r *rateMeter) rate(id string, bytes uint64, at time.Time) float64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.last == nil {
		r.last = map[string]rateSample{}
	}
	p, ok := r.last[id]
	switch {
	case !ok || bytes < p.bytes:
		r.last[id] = rateSample{bytes: bytes, at: at}
		return 0
	case bytes == p.bytes:
		if at.Sub(p.at) > 2*time.Minute { // nothing for a while
			p.rate = 0
			r.last[id] = p
		}
		return p.rate
	case !at.After(p.at):
		return p.rate
	}
	s := rateSample{bytes: bytes, at: at, rate: float64(bytes-p.bytes) / at.Sub(p.at).Seconds()}
	r.last[id] = s
	return s.rate
}

const positionsKV = "mesh/positions"

// Positions returns the saved positions of nodes by key.
func (m *Manager) Positions() map[string]MapPos {
	out := map[string]MapPos{}
	if b, err := m.Store.GetKV(positionsKV); err == nil {
		_ = json.Unmarshal(b, &out)
	}
	return out
}

// SavePositions merges positions into the saved ones.
func (m *Manager) SavePositions(pos map[string]MapPos) error {
	all := m.Positions()
	for k, p := range pos {
		all[k] = p
	}
	b, _ := json.Marshal(all)
	return m.Store.PutKV(positionsKV, b)
}

func linkID(a, b string) (string, string) {
	if a > b {
		a, b = b, a
	}
	return a, b
}

// Map returns the mesh as this node sees it now.
func (m *Manager) Map() MeshMap {
	now := time.Now()
	self := m.PublicKey()
	mm := MeshMap{Self: self, Time: now, Nodes: []MapNode{}, Links: []MapLink{}}
	if m.Geo != nil {
		st := m.Geo.Status()
		mm.Geo = &st
	}
	nodes := m.Nodes()
	pos := m.Positions()
	exits := m.Planner().Exits()
	peers := m.Status().Peers
	byName := map[string]string{} // name → key
	for _, s := range nodes {
		byName[strings.ToLower(s.Name)] = s.Key
	}
	if len(nodes) == 0 { // the node does not run: only this one
		nodes = []mesh.NodeStatus{{Name: m.SiteName(), Key: self, Self: true, Reachable: true, AllowsUs: true, Exports: m.Exports()}}
		if a, _ := m.NodeAddress(); a.IsValid() {
			nodes[0].Addr = a.Addr()
		}
	}
	for _, s := range nodes {
		n := MapNode{Key: s.Key, Name: s.Name, Iface: s.Iface, Version: s.Version, Self: s.Self, Neighbor: s.Neighbor,
			Reachable: s.Reachable, Hops: s.Hops, Path: s.Path, Exit: s.Exit, AllowsUs: s.AllowsUs, Sessions: s.Sessions,
			Updated: s.Updated, Rx: s.RxBytes, Tx: s.TxBytes}
		if s.Self && m.LocalSessions != nil {
			n.Sessions = len(m.LocalSessions())
		}
		if s.Addr.IsValid() {
			n.Addr = s.Addr.String()
		}
		if p, ok := pos[s.Key]; ok {
			n.Pos = &p
		}
		for _, p := range s.Exports {
			n.Exports = append(n.Exports, exportRole(s, p, exits))
		}
		n.Public = slices.Clone(s.Public)
		n.Pools, n.Transit, n.Routed = prefixStrings(s.Sources.Pools), prefixStrings(s.Sources.Transit), prefixStrings(s.Sources.Routed)
		if bw := s.About.Bandwidth; bw.Down > 0 || bw.Up > 0 {
			n.Bandwidth = &MapBandwidth{Down: bw.Down, Up: bw.Up}
		}
		n.Seen = m.seenFrom(s, nodes, peers)
		n.Country, n.CountrySet = s.About.Country, s.About.Country != ""
		if n.Country == "" {
			n.Country = m.Geo.CountryOf(n.Seen)
		}
		mm.Nodes = append(mm.Nodes, n)
	}
	bwOf := map[string]mesh.Bandwidth{}
	for _, s := range nodes {
		bwOf[s.Key] = s.About.Bandwidth
	}
	capOf := func(from, to string) uint64 { return capacity(bwOf[from].Up, bwOf[to].Down) }

	// Links: this node's own ones live (down ones too), the others as their
	// ends tell (one report per link; the lower key's when both tell).
	seen := map[string]bool{}
	for _, p := range peers {
		key := byName[strings.ToLower(p.Name)]
		if key == "" {
			key = p.PublicKey
		}
		a, b := linkID(self, key)
		id := a + "|" + b
		if seen[id] {
			continue
		}
		if p.Source == sourceAuto && !p.Connected && p.State != "disabled" && p.Live.LastUp.IsZero() {
			continue // no direct way between the two (yet): not a link to draw
		}
		seen[id] = true
		l := MapLink{A: a, B: b, State: mesh.StateDown, Own: true, Auto: p.Source == sourceAuto}
		if p.Connected {
			l.State = p.State
			l.RTT, l.Loss, l.MTU = float64(p.Live.RTT.Microseconds())/1000, p.Live.Loss, p.Live.MTU
		}
		if p.State == "disabled" {
			l.State = "disabled"
		}
		l.Rate = m.rates.rate(id, p.Live.RxBytes+p.Live.TxBytes, now)
		out, in := m.rates.rate(id+">", p.Live.TxBytes, now), m.rates.rate(id+"<", p.Live.RxBytes, now)
		if a == self {
			l.AB, l.BA = out, in
		} else {
			l.AB, l.BA = in, out
		}
		l.CapAB, l.CapBA = capOf(a, b), capOf(b, a)
		mm.Links = append(mm.Links, l)
	}
	reported := map[string]mesh.NodeLink{}
	rates := map[string][3]float64{} // both, A to B, B to A
	for _, s := range nodes {
		if s.Self {
			continue
		}
		for _, nl := range s.Links {
			a, b := linkID(s.Key, nl.Key)
			id := a + "|" + b
			if seen[id] {
				continue
			}
			// Every end's counters are followed: the one shown may change.
			at := id + "@" + s.Key
			r := m.rates.rate(at, nl.Rx+nl.Tx, s.Updated)
			out, in := m.rates.rate(at+">", nl.Tx, s.Updated), m.rates.rate(at+"<", nl.Rx, s.Updated)
			if s.Key != a {
				out, in = in, out
			}
			if _, ok := reported[id]; !ok || s.Key == a {
				reported[id], rates[id] = nl, [3]float64{r, out, in}
			}
		}
	}
	ids := make([]string, 0, len(reported))
	for id := range reported {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		nl := reported[id]
		a, b, _ := strings.Cut(id, "|")
		l := MapLink{A: a, B: b, State: nl.State, RTT: float64(nl.RTT.Microseconds()) / 1000, Loss: nl.Loss, MTU: nl.MTU}
		if l.State == "" {
			l.State = mesh.StateUp
		}
		l.Rate, l.AB, l.BA = rates[id][0], rates[id][1], rates[id][2]
		l.CapAB, l.CapBA = capOf(a, b), capOf(b, a)
		mm.Links = append(mm.Links, l)
	}
	return mm
}

// exportRole says what node s's export p means for this node.
func exportRole(s mesh.NodeStatus, p netip.Prefix, exits []Exit) MapExport {
	e := MapExport{Prefix: p.String()}
	if s.Self {
		e.Role = "here"
		return e
	}
	if !s.AllowsUs {
		e.Role = "acl"
		return e
	}
	var ex *Exit
	for i := range exits {
		if exits[i].Prefix == p {
			ex = &exits[i]
		}
	}
	if ex == nil {
		e.Role = "host"
		return e
	}
	e.Rule = ex.Rule
	if slices.ContainsFunc(ex.Others, func(o string) bool { return strings.EqualFold(o, s.Name) }) {
		e.Role = "rule" // left out by a rule; the internet without one: this node's routes
		if ex.Rule == "" && p.Bits() == 0 {
			e.Role = "host"
		}
		return e
	}
	idx := slices.IndexFunc(ex.Candidates, func(c ExitNode) bool { return strings.EqualFold(c.Name, s.Name) })
	if idx < 0 {
		e.Role = "host"
		if ex.Rule != "" {
			e.Role = "rule"
		}
		return e
	}
	c := ex.Candidates[idx]
	switch {
	case !c.Up:
		e.Role = "down"
	case ex.Mode == "balance" || ex.Mode == "" && len(ex.Candidates) > 1 && !ex.Hop.Host:
		e.Role = "balance"
	default:
		e.Role = "backup"
		for _, o := range ex.Candidates[:idx] {
			if o.Up {
				return e
			}
		}
		e.Role = "active"
	}
	return e
}

// capacity is what a link carries one way: the sender's up against the
// receiver's down; one known is enough, none is 0.
func capacity(up, down uint64) uint64 {
	switch {
	case up == 0:
		return down
	case down == 0:
		return up
	}
	return min(up, down)
}

// seenFrom is the address node s is seen from: its own neighbours tell
// where its links come from (this node's live ones first); public
// addresses win over private ones, and names (dialled endpoints) are
// resolved here. Without any: its first endpoint's host, resolved.
func (m *Manager) seenFrom(s mesh.NodeStatus, nodes []mesh.NodeStatus, peers []PeerStatus) string {
	votes := map[string]int{}
	add := func(h string, w int) {
		if h != "" {
			votes[h] += w
		}
	}
	if !s.Self {
		for _, p := range peers {
			if p.PublicKey != s.Key {
				continue
			}
			for _, l := range p.Live.Links {
				h := hostOf(l.Remote)
				if l.Direction == "in" {
					add(h, 3) // its own source address
				} else {
					add(h, 2)
				}
			}
		}
	}
	for _, o := range nodes {
		if o.Key == s.Key || o.Self && !s.Self {
			continue
		}
		for _, l := range o.Links {
			if l.Key == s.Key {
				add(l.Seen, 1)
			}
		}
	}
	best, bestRank := "", -1
	for h, v := range votes {
		a, isAddr := geoip.ParseHost(h)
		if !isAddr {
			r := m.hosts.lookup(h)
			if !r.IsValid() {
				continue
			}
			a, h = r, r.String()
		}
		rank := v
		if !geoip.Special(a) {
			rank += 1000
		}
		if rank > bestRank || rank == bestRank && h < best {
			best, bestRank = h, rank
		}
	}
	if best != "" {
		return best
	}
	for _, e := range s.Public {
		_, hp, _ := strings.Cut(e, "://")
		if hp == "" {
			hp = e
		}
		h := hostOf(hp)
		if _, ok := geoip.ParseHost(h); ok {
			return h
		}
		if r := m.hosts.lookup(h); r.IsValid() {
			return r.String()
		}
	}
	return ""
}

// hostOf is the host of "host:port" (or s itself).
func hostOf(s string) string {
	if h, _, err := net.SplitHostPort(s); err == nil {
		return h
	}
	return s
}

// hostCache resolves names for the map in the background: a lookup gives
// what is known now and asks again when that is old.
type hostCache struct {
	mu      sync.Mutex
	entries map[string]*hostEntry
	resolve func(ctx context.Context, name string) (netip.Addr, error) // tests
}

type hostEntry struct {
	addr    netip.Addr
	at      time.Time
	pending bool
}

const hostTTL = 10 * time.Minute

func (c *hostCache) lookup(name string) netip.Addr {
	if name == "" {
		return netip.Addr{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = map[string]*hostEntry{}
	}
	e := c.entries[name]
	if e == nil {
		e = &hostEntry{}
		c.entries[name] = e
	}
	if !e.pending && time.Since(e.at) > hostTTL {
		e.pending = true
		go c.fetch(name, e)
	}
	return e.addr
}

func (c *hostCache) fetch(name string, e *hostEntry) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	resolve := c.resolve
	if resolve == nil {
		resolve = func(ctx context.Context, name string) (netip.Addr, error) {
			as, err := net.DefaultResolver.LookupNetIP(ctx, "ip", name)
			if err != nil || len(as) == 0 {
				return netip.Addr{}, err
			}
			for _, a := range as { // IPv4 first: the mesh is IPv4
				if a.Unmap().Is4() {
					return a.Unmap(), nil
				}
			}
			return as[0], nil
		}
	}
	a, err := resolve(ctx, name)
	c.mu.Lock()
	defer c.mu.Unlock()
	e.pending, e.at = false, time.Now()
	if err == nil {
		e.addr = a
	}
}
