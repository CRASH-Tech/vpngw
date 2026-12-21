package tunnels

import (
	"encoding/json"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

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
	Rate  float64 `json:"rate"`          // bytes/s, both directions
	Own   bool    `json:"own,omitempty"` // a link of this node (live values)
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
	nodes := m.Nodes()
	pos := m.Positions()
	exits := m.Planner().Exits()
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
		mm.Nodes = append(mm.Nodes, n)
	}

	// Links: this node's own ones live (down ones too), the others as their
	// ends tell (one report per link; the lower key's when both tell).
	seen := map[string]bool{}
	for _, p := range m.Status().Peers {
		key := byName[strings.ToLower(p.Name)]
		if key == "" {
			key = p.PublicKey
		}
		a, b := linkID(self, key)
		id := a + "|" + b
		if seen[id] {
			continue
		}
		seen[id] = true
		l := MapLink{A: a, B: b, State: mesh.StateDown, Own: true}
		if p.Connected {
			l.State = p.State
			l.RTT, l.Loss, l.MTU = float64(p.Live.RTT.Microseconds())/1000, p.Live.Loss, p.Live.MTU
		}
		if p.State == "disabled" {
			l.State = "disabled"
		}
		l.Rate = m.rates.rate(id, p.Live.RxBytes+p.Live.TxBytes, now)
		mm.Links = append(mm.Links, l)
	}
	reported := map[string]mesh.NodeLink{}
	rates := map[string]float64{}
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
			r := m.rates.rate(id+"@"+s.Key, nl.Rx+nl.Tx, s.Updated)
			if _, ok := reported[id]; !ok || s.Key == a {
				reported[id], rates[id] = nl, r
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
		l.Rate = rates[id]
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
