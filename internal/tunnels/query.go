package tunnels

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"sync"
	"time"

	"vpngw/internal/mesh"
	"vpngw/internal/mesh/keys"
)

// Queries between nodes: the panel of one node shows what the others have
// (their VPN sessions, a user's paths, their links' history). Every node
// answers them; the mesh is one trust domain.

// MeshSession is a VPN session of a node of the mesh.
type MeshSession struct {
	Node     string    `json:"node"`
	User     string    `json:"user"`
	Login    string    `json:"login,omitempty"`
	Group    string    `json:"group,omitempty"`
	Protocol string    `json:"proto"`
	Addr     string    `json:"addr"`            // in the node's pool
	From     string    `json:"from,omitempty"`  // the client's own address
	Country  string    `json:"cc,omitempty"`    // From's country, as the asking node looks it up
	Allow    []string  `json:"allow,omitempty"` // what the user may reach (vpnRoutes)
	Since    time.Time `json:"since"`
	In       uint64    `json:"in"`
	Out      uint64    `json:"out"`
	RateIn   float64   `json:"rate_in"`
	RateOut  float64   `json:"rate_out"`
}

// queryTimeout bounds a query of the panel to another node.
const queryTimeout = 4 * time.Second

// handleQuery answers another node (mesh.Node.OnQuery).
func (m *Manager) handleQuery(from mesh.NodeRef, method string, body []byte) ([]byte, error) {
	switch method {
	case "sessions":
		return json.Marshal(m.localSessions())
	case "links":
		return json.Marshal(m.LinkHistory())
	case "user":
		addr, err := netip.ParseAddr(string(body))
		if err != nil {
			return nil, fmt.Errorf("bad address %q", body)
		}
		up, err := m.localUserPaths(addr)
		if err != nil {
			return nil, err
		}
		return json.Marshal(up)
	case "subjects":
		return json.Marshal(m.localSubjects())
	case "trace":
		var q TraceQuery
		if err := json.Unmarshal(body, &q); err != nil {
			return nil, fmt.Errorf("bad trace query: %v", err)
		}
		t, err := m.localTrace(context.Background(), q)
		if err != nil {
			return nil, err
		}
		return json.Marshal(t)
	case "nat":
		var q natQuery
		if err := json.Unmarshal(body, &q); err != nil {
			return nil, fmt.Errorf("bad nat query: %v", err)
		}
		return json.Marshal(m.localNAT(q))
	case "deliver":
		var q deliverQuery
		if err := json.Unmarshal(body, &q); err != nil {
			return nil, fmt.Errorf("bad deliver query: %v", err)
		}
		d, err := m.localDeliver(q)
		if err != nil {
			return nil, err
		}
		return json.Marshal(d)
	}
	return nil, fmt.Errorf("unknown query %q (the node runs another version)", method)
}

func (m *Manager) localSessions() []MeshSession {
	if m.LocalSessions == nil {
		return []MeshSession{}
	}
	out := m.LocalSessions()
	name := m.SiteName()
	for i := range out {
		out[i].Node = name
	}
	return out
}

// query asks a node; this node itself is answered here.
func (m *Manager) query(ctx context.Context, key, method string, body []byte, out any) error {
	m.mu.Lock()
	n := m.node
	m.mu.Unlock()
	var raw []byte
	if o := m.testPeers[key]; o != nil { // tests: another node's manager
		var err error
		if raw, err = o.handleQuery(mesh.NodeRef{Name: m.SiteName()}, method, body); err != nil {
			return err
		}
		return json.Unmarshal(raw, out)
	}
	if key == "" || key == m.PublicKey() || n == nil { // "": this node
		var err error
		if raw, err = m.handleQuery(mesh.NodeRef{Name: m.SiteName()}, method, body); err != nil {
			return err
		}
	} else {
		pub, err := keys.ParsePublicKey(key)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(ctx, queryTimeout)
		defer cancel()
		if raw, err = n.Query(ctx, pub, method, body); err != nil {
			return err
		}
	}
	return json.Unmarshal(raw, out)
}

// MeshSessions returns the VPN sessions of every reachable node (this one
// included), and why a node could not tell its own.
func (m *Manager) MeshSessions(ctx context.Context) ([]MeshSession, map[string]string) {
	nodes := m.Nodes()
	if len(nodes) == 0 {
		return m.withCountries(m.localSessions()), nil
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	var all []MeshSession
	errs := map[string]string{}
	for _, s := range nodes {
		if !s.Self && !s.Reachable {
			errs[s.Name] = "unreachable"
			continue
		}
		wg.Add(1)
		go func(s mesh.NodeStatus) {
			defer wg.Done()
			var got []MeshSession
			err := m.query(ctx, s.Key, "sessions", nil, &got)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errs[s.Name] = err.Error()
				return
			}
			for i := range got {
				got[i].Node = s.Name // as this node knows it
			}
			all = append(all, got...)
		}(s)
	}
	wg.Wait()
	sort.Slice(all, func(i, j int) bool {
		if all[i].Node != all[j].Node {
			return all[i].Node < all[j].Node
		}
		return all[i].User < all[j].User
	})
	return m.withCountries(all), errs
}

// withCountries looks up where the clients connect from.
func (m *Manager) withCountries(ss []MeshSession) []MeshSession {
	for i := range ss {
		ss[i].Country = m.Geo.CountryOf(ss[i].From)
	}
	return ss
}

// NodeLinks returns the history of a node's links (this node's own, or
// another's through a query).
func (m *Manager) NodeLinks(ctx context.Context, key string) ([]LinkHistory, error) {
	var out []LinkHistory
	err := m.query(ctx, key, "links", nil, &out)
	return out, err
}
