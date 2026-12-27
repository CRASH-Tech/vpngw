package tunnels

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"vpngw/internal/mesh"
	"vpngw/internal/policy"
)

// Trace: where the traffic of one client to one destination goes, as its
// ingress node (the node the client is connected or routed to) decides it
// — the network, the exit and its backups, the path through the
// mesh — and what the exit then does with it. The ingress node answers
// the query "trace"; the asker then asks every exit in use ("deliver")
// whether it takes the traffic and where its host sends it.

// TraceQuery says what to trace.
type TraceQuery struct {
	Dst   string `json:"dst,omitempty"`   // an IPv4 address or a name; "" = every way of the client
	Login string `json:"login,omitempty"` // a VPN login of the ingress node
	Host  string `json:"host,omitempty"`  // a host routed through it (a transit network)
}

// Subject is the client a trace is for.
type Subject struct {
	Label string // for people
	// Gateway is its vpnGateway, the internet exits ("" = this node's own
	// route); GatewayFrom says where it comes from ("group dc1").
	Gateway     string
	GatewayFrom string
	// Allow is what it may reach; nil: not limited by this node.
	Allow   []netip.Prefix
	Domains []string // names its connections to go through the domain proxy (vpnDomains)
	// DomainGateway is the internet exit of its domain proxy connections
	// when it differs from Gateway (routed hosts).
	DomainGateway    string
	DomainGatewaySet bool
	About            string // where the subject's settings come from, for people
	// Sources are the addresses its traffic starts from: its live
	// sessions' addresses at the ingress node, else the pool it would get
	// an address from; a routed host's own address.
	Sources []Source
}

// Subjects are who can be traced at a node.
type Subjects struct {
	Node    string   `json:"node"`
	Logins  []string `json:"logins"`
	Sources []string `json:"sources"` // the transit networks
	Groups  []string `json:"groups"`  // IdP groups, traced as "@group"
}

// RouteInfo is a route of a host's main table.
type RouteInfo struct {
	Prefix string `json:"prefix,omitempty"` // "default"; "" none
	Dev    string `json:"dev,omitempty"`
	Via    string `json:"via,omitempty"`
	Error  string `json:"error,omitempty"`
}

// Trace is the answer to "trace".
type Trace struct {
	Node    string `json:"node"` // the ingress node
	Subject string `json:"subject"`
	About   string `json:"about,omitempty"` // where the subject's settings come from
	Dst     string `json:"dst,omitempty"`   // the address traced
	Name    string `json:"name,omitempty"`  // the name it was resolved from
	// Domain: the name is one of the client's vpnDomains (domain proxy).
	Domain bool `json:"domain,omitempty"`
	// Access is "allowed" or "blocked" ("" = not limited by this node);
	// Network the allowed network containing Dst.
	Access  string `json:"access,omitempty"`
	Network string `json:"network,omitempty"`
	// Kind: mesh (through the mesh to a node offering it), internet,
	// host (the ingress host's own routes), node (a node's overlay
	// address), drop (no usable exit).
	Kind   string `json:"kind,omitempty"`
	Prefix string `json:"prefix,omitempty"` // the destination as the planner has it
	// Gateway is the client's vpnGateway when it decides (the internet),
	// GatewayFrom where it comes from; Fallback: none of its nodes is up,
	// the nearest internet exit in another country carries the traffic.
	Gateway     string      `json:"gateway,omitempty"`
	GatewayFrom string      `json:"gateway_from,omitempty"`
	Fallback    bool        `json:"fallback,omitempty"`
	Exit        string      `json:"exit,omitempty"` // the node in use; "" when dropped
	Via         string      `json:"via,omitempty"`  // a next hop or interface of the ingress host
	Exits       []TraceExit `json:"exits"`
	Host        *RouteInfo  `json:"host_route,omitempty"` // the ingress host's route, when its routes decide
	Steps       []string    `json:"steps"`
	// Delivery is what the exits in use say (the asker fills it in).
	Delivery []Delivery `json:"delivery,omitempty"`
	// Ways is every way of the client (no destination given).
	Ways *UserPaths `json:"ways,omitempty"`
	// Sources are the client's addresses the trace is for; SeenAs how each
	// reaches the destination through each exit in use.
	Sources []Source `json:"sources,omitempty"`
	SeenAs  []SeenAs `json:"seen_as,omitempty"`
}

// TraceExit is a candidate exit with its role for this client.
type TraceExit struct {
	Node      string   `json:"node"`
	Self      bool     `json:"self,omitempty"` // the ingress node itself
	Hop       bool     `json:"hop,omitempty"`  // an interface or next hop of the ingress host
	Role      string   `json:"role"`           // in use, backup, down, waiting, bypassed
	Path      []string `json:"path,omitempty"` // from the ingress node, the exit last
	Reachable bool     `json:"reachable"`
	Backup    bool     `json:"backup,omitempty"` // it offers the network as a backup, whatever its role is now
}

// Delivery is how an exit handles traffic for the destination arriving
// from the ingress node.
type Delivery struct {
	Node    string    `json:"node"`
	Error   string    `json:"error,omitempty"`  // it could not be asked
	Export  string    `json:"export,omitempty"` // its export containing the destination
	Accepts bool      `json:"accepts"`
	Reason  string    `json:"reason,omitempty"` // why not
	Route   RouteInfo `json:"route"`
	// Sources: what it does with each source asked about (as they arrive).
	Sources []SourceDelivery `json:"sources,omitempty"`
}

// deliverQuery is the body of "deliver".
type deliverQuery struct {
	Dst  string   `json:"dst"`
	From string   `json:"from"`           // the ingress node's name
	Srcs []string `json:"srcs,omitempty"` // sources as they arrive here, to tell how they are seen
}

// resolveTimeout bounds the ingress node's lookup of a name, within the
// query's own timeout.
const resolveTimeout = 2 * time.Second

// localNets are the ingress host's own networks: its exports, transit and
// backup ones included. The firewall's steer chain gives them the host's
// routes whatever the client's route set, but for the backup ones
// (HostNetworks).
func (m *Manager) localNets() []netip.Prefix { return m.LocalNetworks() }

// subject finds who q is about.
func (m *Manager) subject(q TraceQuery) (Subject, error) {
	switch {
	case q.Host != "":
		a, err := netip.ParseAddr(strings.TrimSpace(q.Host))
		if err != nil || !a.Is4() {
			return Subject{}, fmt.Errorf("%q is not an IPv4 address", q.Host)
		}
		in := false
		for _, s := range m.Cfg.TransitSources() {
			in = in || s.Contains(a)
		}
		if !in {
			return Subject{}, fmt.Errorf("%s is in no transit network here (TUNNEL_EXPORTS ... transit)", a)
		}
		s := Subject{Label: "routed host " + a.String(), Allow: nil, Domains: m.Cfg.TransitDomains(), GatewayFrom: "TUNNEL_EXPORTS (transit via)",
			Gateway: m.Cfg.TransitGateway(), Sources: []Source{{Prefix: netip.PrefixFrom(a, 32), Host: true}}}
		// As the firewall has it (TransitDomainsGateway).
		if gw := m.Cfg.TransitDomainsGateway(); gw != s.Gateway {
			s.DomainGateway, s.DomainGatewaySet = gw, true
		}
		return s, nil
	case q.Login != "":
		if m.LoginSubject == nil {
			return Subject{}, errors.New("this node has no VPN logins")
		}
		return m.LoginSubject(strings.TrimSpace(q.Login))
	}
	return Subject{Label: "any client without vpnGateway", Sources: PoolSources(m.Cfg, netip.Prefix{})}, nil
}

// localSubjects answers "subjects".
func (m *Manager) localSubjects() Subjects {
	s := Subjects{Node: m.SiteName(), Logins: []string{}, Sources: prefixStrings(m.Cfg.TransitSources())}
	if m.Logins != nil {
		s.Logins = append(s.Logins, m.Logins()...)
	}
	s.Groups = []string{}
	if m.Groups != nil {
		s.Groups = append(s.Groups, m.Groups()...)
	}
	return s
}

// localTrace answers "trace" on the ingress node.
func (m *Manager) localTrace(ctx context.Context, q TraceQuery) (Trace, error) {
	sub, err := m.subject(q)
	if err != nil {
		return Trace{}, err
	}
	t, err := m.traceRoute(ctx, q, sub)
	if err != nil {
		return t, err
	}
	t.About = sub.About
	if t.Ways != nil {
		t.Sources = sub.Sources
		m.waysSeen(t.Ways, sub.Sources)
	} else if a, err := netip.ParseAddr(t.Dst); err == nil {
		m.traceSeen(sub, &t, a)
	}
	return t, nil
}

// traceRoute works out where the subject's traffic goes.
func (m *Manager) traceRoute(ctx context.Context, q TraceQuery, sub Subject) (Trace, error) {
	p := m.Planner()
	t := Trace{Node: p.self, Subject: sub.Label, Exits: []TraceExit{}, Steps: []string{}}
	if strings.TrimSpace(q.Dst) == "" {
		allow := sub.Allow
		if allow == nil {
			allow = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
		}
		ways := p.Paths(LocalUser{Gateway: sub.Gateway, Allow: allow, Session: MeshSession{User: sub.Label}})
		t.Ways = &ways
		return t, nil
	}
	addr, name, err := resolveDst(ctx, q.Dst)
	if err != nil {
		return Trace{}, err
	}
	t.Dst, t.Name = addr.String(), name
	step := func(f string, a ...any) { t.Steps = append(t.Steps, fmt.Sprintf(f, a...)) }
	who := sub.Label
	if name != "" {
		step("%s resolves to %s at %s.", name, addr, p.self)
	}
	gw := sub.Gateway
	if name != "" && len(sub.Domains) > 0 && policy.MatchDomain(sub.Domains, name) {
		t.Domain = true
		step("%s is in the domain list of %s (vpnDomains): the client gets an address of the domain pool, and %s makes the connections to %s for it.", name, who, p.self, addr)
		if sub.DomainGatewaySet {
			gw = sub.DomainGateway
		}
	}

	// What the client may reach.
	if sub.Allow != nil && !t.Domain {
		var best netip.Prefix
		for _, a := range sub.Allow {
			if a.Contains(addr) && (!best.IsValid() || a.Bits() > best.Bits()) {
				best = a
			}
		}
		if best.IsValid() {
			t.Access, t.Network = "allowed", best.String()
			step("%s may reach %s: it is in %s of its networks (vpnRoutes).", who, addr, best)
		} else {
			t.Access = "blocked"
			step("%s may not reach %s: it is in none of its networks (vpnRoutes), so the firewall of %s drops it. Where it would go otherwise:", who, addr, p.self)
		}
	}

	host := func(why string) {
		t.Kind = "host"
		t.Exit = p.self
		step("%s", why)
		if m.HostRoute != nil {
			r := m.HostRoute(addr)
			t.Host = &r
			step("%s", describeHostRoute(p.self, r))
		}
	}
	single := netip.PrefixFrom(addr, 32)
	for _, ln := range m.HostNetworks() {
		if ln.Contains(addr) {
			t.Prefix = ln.String()
			host(fmt.Sprintf("%s is a network of %s itself (its local networks, routed hosts or exports): always its host's routes.", ln, p.self))
			return t, nil
		}
	}

	// The planner's destination for addr: a node's overlay address, else
	// the most specific network of the mesh; the internet only for public
	// addresses.
	var hop *Hop
	hops := p.Plan(gw)
	for i := range hops {
		h := &hops[i]
		switch {
		case h.Overlay:
			if h.Prefix.Contains(addr) {
				t.Kind, t.Prefix, t.Exit = "node", h.Prefix.String(), h.Node
				step("%s is the overlay address of node %s: straight to it.", addr, h.Node)
				if s, ok := p.node(h.Node); ok {
					t.Exits = append(t.Exits, TraceExit{Node: s.Name, Role: "in use", Path: s.Path, Reachable: s.Reachable})
					step("%s", pathStep(p.self, s))
				}
				return t, nil
			}
		case h.Prefix.Bits() == 0:
			if !isPrivate(single) && hop == nil {
				hop = h
			}
		case h.Prefix.Contains(addr):
			if hop == nil || h.Prefix.Bits() > hop.Prefix.Bits() {
				hop = h
			}
		}
	}
	if hop == nil {
		host(fmt.Sprintf("No node offers a network containing %s to %s: it is no business of the mesh, the host's own routes take it.", addr, p.self))
		return t, nil
	}
	t.Prefix = hop.Prefix.String()
	internet := hop.Prefix.Bits() == 0
	cands := p.candidates(hop.Prefix, gw)
	byName := map[string]Candidate{}
	var offering []string
	for _, c := range cands {
		byName[strings.ToLower(c.Name)] = c
		if !c.Self && !c.Hop {
			offering = append(offering, c.Name)
		}
	}
	if internet {
		t.Kind = "internet"
		step("%s is on the internet (0.0.0.0/0); internet exits offering it to %s: %s.", addr, p.self, listOr(offering, "none"))
	} else {
		t.Kind = "mesh"
		step("The most specific network of the mesh containing %s is %s, offered to %s by %s.", addr, hop.Prefix, p.self, listOr(offering, "no other node"))
	}

	// How the exit is chosen.
	switch {
	case internet && gw != "":
		t.Gateway, t.GatewayFrom = gw, sub.GatewayFrom
		from := sub.GatewayFrom
		if from == "" {
			from = "its group"
		}
		step("Internet exits %q, from %s: the nearest of these that is up; while none is, the nearest internet exit in another country than %s's; with none the traffic is dropped.", gw, from, p.self)
	case internet:
		step("No vpnGateway: the internet leaves through %s's own default route.", p.self)
	case byName[strings.ToLower(p.self)].Backup && len(offering) == 0:
		step("%s offers it itself, as a backup, and no other node does.", p.self)
	case byName[strings.ToLower(p.self)].Backup:
		step("%s offers it too, as a backup: its host takes it only while no node offering it without the backup mark is up.", p.self)
	case len(offering) == 1:
		step("%s is the only node offering it.", offering[0])
	default:
		step("Several nodes offer it: the more specific network first, then the nodes without the backup mark, nearest first, then the backups. The one in use keeps the traffic while it is up.")
	}

	// Who takes it.
	inUse := ""
	if !hop.Drop {
		inUse = hop.Node
		if hop.NextHop != "" {
			inUse = hop.NextHop
			t.Exit, t.Via = p.self, hop.NextHop
		} else {
			t.Exit = hop.Node
		}
	}
	t.Fallback = hop.Fallback
	for _, n := range hop.Order {
		c := byName[strings.ToLower(n)]
		e := TraceExit{Node: n, Self: c.Self, Hop: c.Hop, Reachable: c.Up, Backup: c.Backup}
		switch {
		case inUse != "" && strings.EqualFold(n, inUse):
			e.Role = "in use"
		case !c.Up:
			e.Role = "down"
		case !c.Settled:
			e.Role = "waiting"
		default:
			e.Role = "backup"
		}
		if !e.Self && !e.Hop {
			if s, ok := p.node(n); ok {
				e.Node, e.Path = s.Name, s.Path
			}
		}
		t.Exits = append(t.Exits, e)
	}
	for _, e := range t.Exits {
		if e.Hop && !e.Reachable {
			step("%s is no node of the mesh, and no interface or next hop of %s's host.", e.Node, p.self)
		}
	}
	switch {
	case hop.Drop:
		t.Kind = "drop"
		step("No exit is usable now: the traffic is dropped, never sent through %s's default route instead.", p.self)
	case hop.NextHop != "":
		step("In use: %s of %s's host (a vpnGateway naming no node).", hop.NextHop, p.self)
	case hop.Host:
		t.Kind = "host"
		if internet {
			step("In use: %s's own default route.", p.self)
		} else {
			step("In use: %s itself, its host's routes.", p.self)
		}
		if m.HostRoute != nil {
			r := m.HostRoute(addr)
			t.Host = &r
			step("%s", describeHostRoute(p.self, r))
		}
	default:
		if s, ok := p.node(hop.Node); ok {
			step("In use: %s. %s", s.Name, pathStep(p.self, s))
		}
	}
	if hop.Fallback {
		step("None of %s is up: the nearest internet exit in another country carries it until one is back.", gw)
	}
	if internet && t.Kind == "internet" && m.HostRoute != nil {
		// The host's specific routes come before the internet exit.
		if r := m.HostRoute(addr); r.Error == "" && r.Prefix != "" && r.Prefix != "default" {
			t.Kind, t.Exit, t.Host = "host", p.self, &r
			for i := range t.Exits {
				if t.Exits[i].Role == "in use" {
					t.Exits[i].Role = "bypassed"
				}
			}
			step("But %s's host has a route of its own for %s (%s): the host's specific routes come before the internet exit, so it takes it.", p.self, addr, r.Prefix)
			step("%s", describeHostRoute(p.self, r))
		}
	}
	if t.Kind != "host" {
		for _, e := range t.Exits {
			if e.Role == "waiting" {
				step("%s came back less than %s ago: it takes the traffic again after that, so a flapping node does not move it back and forth.", e.Node, m.failbackHold())
			}
		}
	}
	var backups []string
	for _, e := range t.Exits {
		if e.Role == "backup" || e.Role == "waiting" {
			backups = append(backups, e.Node)
		}
	}
	if len(backups) > 0 && t.Kind != "host" {
		step("While it is down: %s, in this order.", strings.Join(backups, ", "))
	}
	return t, nil
}

func listOr(names []string, none string) string {
	if len(names) == 0 {
		return none
	}
	return strings.Join(names, ", ")
}

// pathStep tells the way from the ingress node to s.
func pathStep(self string, s mesh.NodeStatus) string {
	switch {
	case !s.Reachable:
		return "No path to it now."
	case len(s.Path) <= 1:
		return "Direct link from " + self + "."
	default:
		return fmt.Sprintf("%d hops: %s → %s.", len(s.Path), self, strings.Join(s.Path, " → "))
	}
}

func describeHostRoute(node string, r RouteInfo) string {
	switch {
	case r.Error != "" && r.Prefix == "":
		return node + "'s host has no route for it (" + r.Error + ")."
	case r.Error != "":
		return node + "'s host route " + r.Prefix + " is " + r.Error + "."
	}
	s := node + "'s host sends it "
	if r.Via != "" {
		s += "via " + r.Via + " "
	}
	s += "on " + r.Dev + " (route " + r.Prefix + ")."
	return s
}

// resolveDst reads an address, or looks a name up (IPv4) at this node.
func resolveDst(ctx context.Context, s string) (netip.Addr, string, error) {
	s = strings.TrimSpace(s)
	if a, err := netip.ParseAddr(s); err == nil {
		if !a.Is4() {
			return netip.Addr{}, "", errors.New("only IPv4 destinations are routed")
		}
		return a, "", nil
	}
	if p, err := netip.ParsePrefix(s); err == nil && p.Addr().Is4() {
		return p.Masked().Addr().Next(), "", nil // a network: its first address
	}
	name, err := policy.NormalizeDomain(s)
	if err != nil || strings.HasPrefix(s, "!") || strings.Contains(s, "*") {
		return netip.Addr{}, "", fmt.Errorf("%q is no IPv4 address or host name", s)
	}
	ctx, cancel := context.WithTimeout(ctx, resolveTimeout)
	defer cancel()
	as, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", name)
	if err != nil {
		var de *net.DNSError
		if errors.As(err, &de) && de.IsNotFound {
			return netip.Addr{}, "", fmt.Errorf("%s does not resolve", name)
		}
		return netip.Addr{}, "", fmt.Errorf("looking up %s: %v", name, err)
	}
	if len(as) == 0 {
		return netip.Addr{}, "", fmt.Errorf("%s has no IPv4 address", name)
	}
	return as[0].Unmap(), name, nil
}

// localDeliver answers "deliver": whether this node takes traffic for dst
// from the ingress node, and where its host sends it.
func (m *Manager) localDeliver(q deliverQuery) (d Delivery, err error) {
	dst, err := netip.ParseAddr(q.Dst)
	if err != nil || !dst.Is4() {
		return Delivery{}, fmt.Errorf("bad address %q", q.Dst)
	}
	d = Delivery{Node: m.SiteName()}
	if m.HostRoute != nil {
		d.Route = m.HostRoute(dst)
	}
	defer func() {
		if !d.Accepts {
			return
		}
		for _, s := range q.Srcs {
			if p, ok := parseSource(s); ok {
				sd := m.deliverSource(p, dst, q.From, false)
				sd.Src = s
				d.Sources = append(d.Sources, sd)
			}
		}
	}()
	if strings.EqualFold(q.From, d.Node) {
		d.Accepts = true // its own clients
		return d, nil
	}
	exports := m.Exports()
	if sp := spec(exports, netip.PrefixFrom(dst, 32)); sp >= 0 {
		for _, e := range exports {
			if e.Bits() == sp && (sp == 0 || e.Contains(dst)) {
				d.Export = e.String()
				break
			}
		}
	}
	switch {
	case d.Export == "" && isPrivate(netip.PrefixFrom(dst, 32)) && spec(exports, netip.MustParsePrefix("0.0.0.0/0")) == 0:
		d.Reason = "its 0.0.0.0/0 is the internet only: private addresses only where it exports them"
	case d.Export == "":
		d.Reason = "it offers no network containing " + dst.String()
	default:
		d.Accepts = true
	}
	return d, nil
}

// Subjects asks a node (by key) who can be traced there.
func (m *Manager) Subjects(ctx context.Context, node string) (Subjects, error) {
	var out Subjects
	err := m.query(ctx, node, "subjects", nil, &out)
	return out, err
}

// Trace asks the ingress node (by key) for the trace, then every exit in
// use how it delivers the traffic.
func (m *Manager) Trace(ctx context.Context, node string, q TraceQuery) (Trace, error) {
	body, _ := json.Marshal(q)
	var t Trace
	if err := m.query(ctx, node, "trace", body, &t); err != nil {
		return t, err
	}
	if t.Dst == "" || t.Kind == "node" || t.Kind == "host" && t.Host != nil {
		return t, nil
	}
	var asks []string
	for _, e := range t.Exits {
		if (e.Role == "in use" || e.Role == "shares") && !e.Hop {
			asks = append(asks, e.Node)
		}
	}
	keys := map[string]string{}
	ingressKey := node
	for _, s := range m.Nodes() {
		keys[strings.ToLower(s.Name)] = s.Key
	}
	t.Delivery = make([]Delivery, len(asks))
	var wg sync.WaitGroup
	for i, name := range asks {
		key := keys[strings.ToLower(name)]
		if strings.EqualFold(name, t.Node) {
			key = ingressKey
		}
		t.Delivery[i] = Delivery{Node: name}
		if key == "" {
			t.Delivery[i].Error = "not a node this one knows"
			continue
		}
		wg.Add(1)
		go func(i int, key string) {
			defer wg.Done()
			b, _ := json.Marshal(deliverQuery{Dst: t.Dst, From: t.Node, Srcs: pendingSources(t.SeenAs, t.Delivery[i].Node)})
			var d Delivery
			if err := m.query(ctx, key, "deliver", b, &d); err != nil {
				t.Delivery[i].Error = err.Error()
				return
			}
			d.Node = t.Delivery[i].Node // as this node knows it
			t.Delivery[i] = d
		}(i, key)
	}
	wg.Wait()
	for _, d := range t.Delivery {
		why := d.Error
		if why == "" && !d.Accepts {
			why = d.Node + " does not take it: " + d.Reason
		}
		completeSeen(t.SeenAs, d.Node, d.Sources, why)
	}
	return t, nil
}
