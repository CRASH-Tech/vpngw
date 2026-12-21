package tunnels

import (
	"sort"
	"sync"
	"time"

	"vpngw/internal/mesh"
)

// The history of this node's links for the mesh map: a sample of every
// link every historyEvery, kept for historySpan. Other nodes ask for it
// (query "links"); each node keeps only its own.

const (
	historyEvery = 15 * time.Second
	historySpan  = time.Hour
)

// LinkSample is a link at one moment. Rx and Tx are the bytes so far, so
// two samples give the throughput between them.
type LinkSample struct {
	T    int64   `json:"t"` // unix seconds
	Up   bool    `json:"up"`
	RTT  float64 `json:"rtt,omitempty"` // ms
	Loss float64 `json:"loss,omitempty"`
	Rx   uint64  `json:"rx"`
	Tx   uint64  `json:"tx"`
}

// LinkHistory is the history of one link of a node.
type LinkHistory struct {
	Neighbor string       `json:"neighbor"`
	Key      string       `json:"key"` // the neighbour's public key
	Samples  []LinkSample `json:"samples"`
}

type linkHistory struct {
	mu    sync.Mutex
	links map[string][]LinkSample // by neighbour
}

// sample records every link of the running node.
func (m *Manager) sample(now time.Time) {
	m.mu.Lock()
	n := m.node
	m.mu.Unlock()
	if n == nil {
		return
	}
	h := &m.history
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.links == nil {
		h.links = map[string][]LinkSample{}
	}
	seen := map[string]bool{}
	for _, p := range n.Peers() {
		seen[p.Name] = true
		up := p.State == mesh.StateUp || p.State == mesh.StateDegraded
		s := LinkSample{T: now.Unix(), Up: up, Rx: p.RxBytes, Tx: p.TxBytes}
		if up {
			s.RTT, s.Loss = float64(p.RTT.Microseconds())/1000, p.Loss
		}
		ss := append(h.links[p.Name], s)
		cut := 0
		for cut < len(ss) && now.Unix()-ss[cut].T > int64(historySpan/time.Second) {
			cut++
		}
		h.links[p.Name] = ss[cut:]
	}
	for name := range h.links {
		if !seen[name] {
			delete(h.links, name)
		}
	}
}

// LinkHistory returns the history of this node's links.
func (m *Manager) LinkHistory() []LinkHistory {
	keys := map[string]string{}
	for _, p := range m.Peers() {
		keys[p.Name] = p.PublicKey
	}
	h := &m.history
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]LinkHistory, 0, len(h.links))
	for name, ss := range h.links {
		out = append(out, LinkHistory{Neighbor: name, Key: keys[name], Samples: append([]LinkSample(nil), ss...)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Neighbor < out[j].Neighbor })
	return out
}
