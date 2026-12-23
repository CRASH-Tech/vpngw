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
	"vpngw/internal/policy"
	"vpngw/internal/store"
)

// Queries between nodes: the panel of one node shows what the others have
// (their VPN sessions, a user's paths, their links' history). Every node
// answers them; the mesh is one trust domain.

// MeshSession is a VPN session of a node of the mesh.
type MeshSession struct {
	Node     string   `json:"node"`
	User     string   `json:"user"`
	Login    string   `json:"login,omitempty"`
	Group    string   `json:"group,omitempty"`
	Protocol string   `json:"proto"`
	Addr     string   `json:"addr"`            // in the node's pool
	From     string   `json:"from,omitempty"`  // the client's own address
	Country  string   `json:"cc,omitempty"`    // From's country, as the asking node looks it up
	Allow    []string `json:"allow,omitempty"` // what the user may reach (vpnRoutes)
	// Internet: the login has the internet (less the user's exclusions,
	// when Allow is their complement).
	Internet bool          `json:"internet,omitempty"`
	Rules    *SessionRules `json:"rules,omitempty"` // the user's own rules on it; nil: none
	// Exit: where its internet leaves now (ExitNamer); ExitCC: that node's
	// country, as the asking node knows it. VPNDNS: the client is given
	// the VPN's DNS servers.
	Exit    string    `json:"exit,omitempty"`
	ExitCC  string    `json:"exit_cc,omitempty"`
	VPNDNS  bool      `json:"vpn_dns,omitempty"`
	Since   time.Time `json:"since"`
	In      uint64    `json:"in"`
	Out     uint64    `json:"out"`
	RateIn  float64   `json:"rate_in"`
	RateOut float64   `json:"rate_out"`
}

// SessionRules are the user's own rules a session follows now (the
// firewall and the DNS server take new ones at once).
type SessionRules struct {
	Only     bool     `json:"only,omitempty"`     // only what is listed goes through the VPN
	Names    []string `json:"names,omitempty"`    // the user's domains, "!name" excluded
	Excluded []string `json:"excluded,omitempty"` // networks kept outside the VPN
	OwnDNS   bool     `json:"own_dns,omitempty"`
	// Bypass: addresses of excluded names that leave around the exit now.
	Bypass []string `json:"bypass,omitempty"`
	// Changed: the client's routes came with another profile (earlier
	// rules or groups): a reconnect takes the new ones.
	Changed bool `json:"changed,omitempty"`
}

// RulesOf describes the user's own rules of a session's profile now
// (cur) for the map; routed is the profile its routes came with, bypass
// the addresses of excluded names leaving around its exit. Nil when the
// profile has no rules of the user and the routes are current.
func RulesOf(cur, routed *policy.Profile, bypass []netip.Addr) *SessionRules {
	if cur == nil {
		return nil
	}
	r := &SessionRules{Only: cur.Only, Names: cur.Names, OwnDNS: cur.OwnDNS,
		Changed: routed != nil && routed.ID != cur.ID}
	for _, p := range policy.Intersect(cur.Keep, cur.Reach) {
		r.Excluded = append(r.Excluded, p.String())
	}
	for _, a := range bypass {
		r.Bypass = append(r.Bypass, a.String())
	}
	if !r.Only && len(r.Names) == 0 && len(r.Excluded) == 0 && !r.Changed {
		return nil
	}
	return r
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
	case "traffic":
		t, err := m.localTraffic(string(body))
		if err != nil {
			return nil, err
		}
		return json.Marshal(t)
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

// askAll asks every reachable node (this one included) at once; got is
// called with each answer, one at a time. Nodes that could not answer are
// in the errors by name.
func (m *Manager) askAll(ctx context.Context, method string, body []byte, got func(s mesh.NodeStatus, raw json.RawMessage)) map[string]string {
	nodes := m.Nodes()
	if len(nodes) == 0 { // the node does not run: this gateway alone
		nodes = []mesh.NodeStatus{{Name: m.SiteName(), Self: true}}
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	errs := map[string]string{}
	for _, s := range nodes {
		if !s.Self && !s.Reachable {
			errs[s.Name] = "unreachable"
			continue
		}
		wg.Add(1)
		go func(s mesh.NodeStatus) {
			defer wg.Done()
			var raw json.RawMessage
			key := s.Key
			if s.Self {
				key = ""
			}
			err := m.query(ctx, key, method, body, &raw)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errs[s.Name] = err.Error()
				return
			}
			got(s, raw)
		}(s)
	}
	wg.Wait()
	return errs
}

// MeshSessions returns the VPN sessions of every reachable node (this one
// included), and why a node could not tell its own.
func (m *Manager) MeshSessions(ctx context.Context) ([]MeshSession, map[string]string) {
	var all []MeshSession
	errs := m.askAll(ctx, "sessions", nil, func(s mesh.NodeStatus, raw json.RawMessage) {
		var got []MeshSession
		if err := json.Unmarshal(raw, &got); err != nil {
			return
		}
		for i := range got {
			got[i].Node = s.Name // as this node knows it
		}
		all = append(all, got...)
	})
	sort.Slice(all, func(i, j int) bool {
		if all[i].Node != all[j].Node {
			return all[i].Node < all[j].Node
		}
		return all[i].User < all[j].User
	})
	return m.withCountries(all), errs
}

// NodeTraffic is a user's traffic counted at one node: the node their
// sessions there ran on.
type NodeTraffic struct {
	Node string `json:"node"`
	store.TrafficSeries
}

// userTraffic answers the query "traffic": Known is false when nobody of
// that name has signed in to the node.
type userTraffic struct {
	Known bool `json:"known"`
	store.TrafficSeries
}

func (m *Manager) localTraffic(name string) (userTraffic, error) {
	if m.Store == nil || name == "" {
		return userTraffic{}, nil
	}
	u, err := m.Store.UserByUsername(name)
	if store.IsNotFound(err) {
		return userTraffic{}, nil
	} else if err != nil {
		return userTraffic{}, err
	}
	s, err := m.Store.TrafficSeriesOf(u.ID, time.Now())
	return userTraffic{Known: true, TrafficSeries: s}, err
}

// UserTraffic returns a user's traffic history at every reachable node
// that knows them, by node name, and why a node could not tell.
func (m *Manager) UserTraffic(ctx context.Context, name string) ([]NodeTraffic, map[string]string) {
	var out []NodeTraffic
	errs := m.askAll(ctx, "traffic", []byte(name), func(s mesh.NodeStatus, raw json.RawMessage) {
		var t userTraffic
		if json.Unmarshal(raw, &t) == nil && t.Known {
			out = append(out, NodeTraffic{Node: s.Name, TrafficSeries: t.TrafficSeries})
		}
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Node < out[j].Node })
	return out, errs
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
