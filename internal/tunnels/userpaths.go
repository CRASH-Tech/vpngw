package tunnels

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"vpngw/internal/policy"
)

// A user's paths: every way the traffic of one VPN session can take
// through the mesh, as its ingress node (the node it is connected to)
// decides them, with its traffic per way. Asked from the ingress node with
// the query "user" (body: the session's pool address).

// LocalUser is what this gateway knows about one of its VPN sessions.
type LocalUser struct {
	Session MeshSession
	Key     string         // the planner's key: spreads balanced exits (the user name)
	Rules   []policy.Rule  // the group's exit rules (vpnPolicy, vpnGateway)
	Allow   []netip.Prefix // what the user may reach (vpnRoutes)
	Usage   []IfaceTraffic // its traffic by interface
	// UsageErr says why Usage is missing.
	UsageErr string
}

// IfaceTraffic is a session's traffic through one interface of the host.
type IfaceTraffic struct {
	Iface string
	Out   uint64 // from the client, leaving through Iface
	In    uint64 // arriving through Iface for the client
}

// UserPaths is the answer to "user".
type UserPaths struct {
	Node     string      `json:"node"` // the ingress node
	Session  MeshSession `json:"session"`
	Allowed  []string    `json:"allowed"`
	Routes   []UserRoute `json:"routes"`
	Exits    []UserExit  `json:"exits"`
	UsageErr string      `json:"usage_error,omitempty"`
}

// UserRoute is where the user's traffic to some networks goes.
type UserRoute struct {
	// Networks are what of Prefix the user may reach; empty with Internet:
	// all of the internet.
	Networks []string `json:"networks,omitempty"`
	Prefix   string   `json:"prefix"` // the destination as the planner has it
	Internet bool     `json:"internet,omitempty"`
	Exit     string   `json:"exit,omitempty"` // the node in use; "" when dropped
	Host     bool     `json:"host,omitempty"` // the ingress node's own routes
	Via      string   `json:"via,omitempty"`  // a next hop or interface of the ingress host
	Drop     bool     `json:"drop,omitempty"` // no exit is usable
	Backups  []string `json:"backups,omitempty"`
	Denied   []string `json:"denied,omitempty"`
	Rule     string   `json:"rule,omitempty"`
	// Seen is how the client is seen there (from the records).
	Seen []SeenAs `json:"seen,omitempty"`
}

// UserExit is one way out (a node, or an interface of the ingress node)
// with the user's traffic through it.
type UserExit struct {
	Node      string   `json:"node"`
	Self      bool     `json:"self,omitempty"` // the ingress node itself
	Iface     string   `json:"iface,omitempty"`
	Path      []string `json:"path,omitempty"` // from the ingress node, it last
	Reachable bool     `json:"reachable"`
	Out       uint64   `json:"out"`
	In        uint64   `json:"in"`
}

// siteRanges are the private ranges networks of sites come from (not
// loopback, link-local or multicast, which privateNets also keeps from
// "the internet").
var siteRanges = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16")}

// intersect returns the parts of p that allow covers.
func intersect(allow []netip.Prefix, p netip.Prefix) []netip.Prefix {
	return policy.Subtract([]netip.Prefix{p}, policy.Subtract([]netip.Prefix{p}, allow))
}

func prefixStrings(ps []netip.Prefix) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.String()
	}
	return out
}

// Paths describes the ways of a user of this node.
func (p *Planner) Paths(u LocalUser) UserPaths {
	up := UserPaths{Node: p.self, Session: u.Session, Allowed: prefixStrings(u.Allow), Routes: []UserRoute{}, Exits: []UserExit{}, UsageErr: u.UsageErr}
	up.Session.Node = p.self
	whole := false
	for _, a := range u.Allow {
		whole = whole || a.Bits() == 0
	}
	var meshNets []netip.Prefix
	for _, h := range p.Plan(u.Key, u.Rules) {
		if h.Overlay {
			continue
		}
		r := UserRoute{Prefix: h.Prefix.String(), Rule: h.Rule, Denied: h.Denied, Host: h.Host, Via: h.NextHop, Drop: h.Drop}
		if h.Prefix.Bits() == 0 {
			public := policy.Subtract(u.Allow, privateNets)
			if len(public) == 0 {
				continue // no internet for this user
			}
			r.Internet = true
			if !whole {
				r.Networks = prefixStrings(public)
			}
		} else {
			nets := intersect(u.Allow, h.Prefix)
			if len(nets) == 0 {
				continue
			}
			r.Networks = prefixStrings(nets)
			meshNets = append(meshNets, h.Prefix)
		}
		if !h.Drop {
			r.Exit = h.Node
			if r.Via != "" {
				r.Exit = p.self
			}
		}
		for _, n := range h.Order {
			if !strings.EqualFold(n, r.Exit) {
				r.Backups = append(r.Backups, n)
			}
		}
		up.Routes = append(up.Routes, r)
	}
	// The private networks the user may reach that no node offers: the
	// ingress node's own routes (its sites, the hosts it routes). Told as
	// the allowed ranges the mesh does not cover whole, not as the pieces
	// left between the mesh's networks.
	var rest []netip.Prefix
	for _, q := range policy.Subtract(u.Allow, policy.Subtract(u.Allow, siteRanges)) {
		if len(policy.Subtract([]netip.Prefix{q}, meshNets)) > 0 {
			rest = append(rest, q)
		}
	}
	if len(rest) > 0 {
		up.Routes = append(up.Routes, UserRoute{Networks: prefixStrings(rest), Exit: p.self, Host: true})
	}

	// The ways out: every node a route names, and every interface the
	// user's traffic used.
	type key struct{ node, iface string }
	exits := map[key]*UserExit{}
	var order []key
	add := func(k key) *UserExit {
		if e := exits[k]; e != nil {
			return e
		}
		e := &UserExit{Node: k.node, Iface: k.iface, Self: p.isSelf(k.node), Reachable: true}
		if !e.Self {
			if s, ok := p.node(k.node); ok {
				e.Node, e.Iface, e.Path, e.Reachable = s.Name, s.Iface, s.Path, s.Reachable
			} else {
				e.Reachable = false
			}
		}
		exits[k] = e
		order = append(order, k)
		return e
	}
	selfSeen := false
	for _, t := range u.Usage {
		node := p.self
		if s, ok := p.node(t.Iface); ok && strings.EqualFold(s.Iface, t.Iface) {
			node = s.Name
		}
		k := key{strings.ToLower(node), ""}
		if p.isSelf(node) {
			k.iface = t.Iface
		}
		e := add(k)
		if e.Self {
			e.Node, e.Iface = p.self, t.Iface
			selfSeen = true
		}
		e.Out += t.Out
		e.In += t.In
	}
	for _, r := range up.Routes {
		for _, n := range append([]string{r.Exit}, r.Backups...) {
			switch {
			case n == "":
			case p.isSelf(n):
				if !selfSeen { // the host's routes, when no traffic says which interface
					e := add(key{strings.ToLower(n), r.Via})
					e.Node, e.Iface = p.self, r.Via
					selfSeen = true
				}
			default:
				if _, ok := p.nodeKnown(n); ok { // not an interface or next hop of this host
					add(key{strings.ToLower(n), ""})
				}
			}
		}
	}
	for _, k := range order {
		up.Exits = append(up.Exits, *exits[k])
	}
	sort.SliceStable(up.Exits, func(i, j int) bool {
		a, b := up.Exits[i], up.Exits[j]
		if a.In+a.Out != b.In+b.Out {
			return a.In+a.Out > b.In+b.Out
		}
		return false
	})
	return up
}

// localUserPaths answers "user" for a session of this node.
func (m *Manager) localUserPaths(addr netip.Addr) (UserPaths, error) {
	if m.LocalUser == nil {
		return UserPaths{}, fmt.Errorf("this node has no VPN sessions")
	}
	u, ok := m.LocalUser(addr)
	if !ok {
		return UserPaths{}, fmt.Errorf("no session with address %s (disconnected?)", addr)
	}
	up := m.Planner().Paths(u)
	m.waysSeen(&up, []Source{{Prefix: netip.PrefixFrom(addr, 32), Proto: u.Session.Protocol, Live: true}})
	return up, nil
}

// UserPaths asks a user's ingress node (by key) for the user's paths; addr
// is the session's pool address.
func (m *Manager) UserPaths(ctx context.Context, node string, addr netip.Addr) (UserPaths, error) {
	var out UserPaths
	err := m.query(ctx, node, "user", []byte(addr.String()), &out)
	return out, err
}
