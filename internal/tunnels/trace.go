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
// — the network, the rule, the exit and its backups, the path through the
// mesh — and what the exit then does with it. The ingress node answers
// the query "trace"; the asker then asks every exit in use ("deliver")
// whether it takes the traffic and where its host sends it.

// TraceQuery says what to trace.
type TraceQuery struct {
	Dst   string `json:"dst,omitempty"`   // an IPv4 address or a name; "" = every way of the client
	Login string `json:"login,omitempty"` // a VPN login of the ingress node
	Host  string `json:"host,omitempty"`  // a host routed through it (TUNNEL_TRANSIT_SOURCES)
}

// Subject is the client a trace is for.
type Subject struct {
	Label string // for people
	Key   string // the planner's key: spreads balanced exits ("" = no particular client)
	Rules []policy.Rule
	// RulesFrom says where Rules come from ("group dc1").
	RulesFrom string
	// Allow is what it may reach; nil: not limited by this node.
	Allow   []netip.Prefix
	Domains []string // names its connections to go through the domain proxy (vpnDomains)
	// DomainRules are the exit rules of its domain proxy connections when
	// they differ from Rules (routed hosts).
	DomainRules    []policy.Rule
	DomainRulesSet bool
	Note           string // how Key was chosen, for people
	About          string // where the subject's settings come from, for people
	// Sources are the addresses its traffic starts from: its live
	// sessions' addresses at the ingress node, else the pool it would get
	// an address from; a routed host's own address.
	Sources []Source
}

// Subjects are who can be traced at a node.
type Subjects struct {
	Node    string   `json:"node"`
	Logins  []string `json:"logins"`
	Sources []string `json:"sources"` // TUNNEL_TRANSIT_SOURCES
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
	Kind     string      `json:"kind,omitempty"`
	Prefix   string      `json:"prefix,omitempty"` // the destination as the planner has it
	Rule     string      `json:"rule,omitempty"`
	RuleFrom string      `json:"rule_from,omitempty"` // "gateway" or what Subject.RulesFrom says
	Mode     string      `json:"mode,omitempty"`      // the rule's; "" = default
	Exit     string      `json:"exit,omitempty"`      // the node in use; "" when shared or dropped
	Via      string      `json:"via,omitempty"`       // a next hop or interface of the ingress host
	Shared   []string    `json:"shared,omitempty"`    // no particular client: each of these takes some
	Exits    []TraceExit `json:"exits"`
	Denied   []string    `json:"denied,omitempty"`
	Host     *RouteInfo  `json:"host_route,omitempty"` // the ingress host's route, when its routes decide
	Steps    []string    `json:"steps"`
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
	Role      string   `json:"role"`           // in use, shares, backup, down, waiting
	Path      []string `json:"path,omitempty"` // from the ingress node, the exit last
	Reachable bool     `json:"reachable"`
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

// localNets are the networks the ingress host always routes itself: its
// TUNNEL_LOCAL_NETWORKS, the hosts routed through it and its exports (the
// firewall's steer chain gives them the host's routes, whatever the
// client's route set).
func (m *Manager) localNets() []netip.Prefix {
	return append(append(m.Cfg.LocalNetworks(), m.Cfg.TransitSources()...), m.LocalNetworks()...)
}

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
			return Subject{}, fmt.Errorf("%s is in no network of TUNNEL_TRANSIT_SOURCES here", a)
		}
		s := Subject{Label: "routed host " + a.String(), Allow: nil, Domains: m.Cfg.TransitDomains(), RulesFrom: "TUNNEL_TRANSIT_GATEWAY",
			Sources: []Source{{Prefix: netip.PrefixFrom(a, 32), Host: true}}}
		if gw := m.Cfg.Str("TUNNEL_TRANSIT_GATEWAY"); gw != "" {
			if r, err := policy.GatewayRule(gw); err == nil {
				s.Rules = []policy.Rule{r}
			}
		}
		// As the firewall has them (TransitDomainsPolicy).
		if gw := m.Cfg.Str("TUNNEL_TRANSIT_DOMAINS_GATEWAY"); gw != "" && gw != m.Cfg.Str("TUNNEL_TRANSIT_GATEWAY") {
			if r, err := policy.GatewayRule(gw); err == nil {
				s.DomainRules, s.DomainRulesSet = []policy.Rule{r}, true
			}
		}
		if m.HostKey != nil {
			s.Key = m.HostKey(a)
			s.Note = "routed hosts are spread over 64 buckets by their address: this one is " + strings.Replace(s.Key, "host-", "bucket ", 1)
		}
		return s, nil
	case q.Login != "":
		if m.LoginSubject == nil {
			return Subject{}, errors.New("this node has no VPN logins")
		}
		return m.LoginSubject(strings.TrimSpace(q.Login))
	}
	return Subject{Label: "any client without group rules", Sources: PoolSources(m.Cfg, netip.Prefix{})}, nil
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
		ways := p.Paths(LocalUser{Key: sub.Key, Rules: sub.Rules, Allow: allow, Session: MeshSession{User: sub.Label}})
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
	rules := sub.Rules
	if name != "" && len(sub.Domains) > 0 && policy.MatchDomain(sub.Domains, name) {
		t.Domain = true
		step("%s is in the domain list of %s (vpnDomains): the client gets an address of the domain pool, and %s makes the connections to %s for it.", name, who, p.self, addr)
		if sub.DomainRulesSet {
			rules = sub.DomainRules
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
	for _, ln := range m.localNets() {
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
	hops := p.Plan(sub.Key, rules)
	for i := range hops {
		h := &hops[i]
		switch {
		case h.Overlay:
			if h.Prefix.Contains(addr) {
				t.Kind, t.Prefix, t.Exit = "node", h.Prefix.String(), h.Node
				step("%s is the overlay address of node %s: straight to it, no exit rules.", addr, h.Node)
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
	cands, nextHops := p.candidates(hop.Prefix, rules)
	byName := map[string]policy.Candidate{}
	var offering []string
	for _, c := range cands {
		byName[strings.ToLower(c.Name)] = c
		if !c.Self && !nextHops[strings.ToLower(c.Name)] {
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

	// The rule.
	t.Rule = hop.Rule
	if hop.Rule != "" {
		t.RuleFrom = "gateway"
		for _, r := range rules {
			if r.String() == hop.Rule {
				t.RuleFrom = sub.RulesFrom
				if t.RuleFrom == "" {
					t.RuleFrom = "group"
				}
			}
		}
		if r, err := policy.ParseRule(hop.Rule); err == nil {
			t.Mode = r.Mode
		}
		from := "this node's rule (TUNNEL_POLICY)"
		if t.RuleFrom != "gateway" {
			from = "the rule of " + t.RuleFrom + ", over the gateway's"
		}
		step("Rule %q decides: %s.", hop.Rule, from)
	} else if internet {
		step("No rule for the internet: it leaves through %s's own default route.", p.self)
	} else if len(offering) == 1 {
		step("No rule for it, and %s is the only node offering it.", offering[0])
	} else {
		step("No rule for it: the nodes offering the most specific network share the clients, each client staying on one; the others are backups.")
	}
	if len(hop.Denied) > 0 {
		t.Denied = hop.Denied
		step("Never %s: a deny rule.", strings.Join(hop.Denied, ", "))
	}

	// Who takes it.
	shared := p.shared(hop, byName, sub.Key)
	if len(shared) > 1 {
		t.Shared = shared
	}
	inUse := map[string]bool{}
	for _, n := range shared {
		inUse[strings.ToLower(n)] = true
	}
	if !hop.Drop && len(t.Shared) == 0 {
		switch {
		case hop.NextHop != "":
			t.Exit, t.Via = p.self, hop.NextHop
			inUse[strings.ToLower(hop.NextHop)] = true
		default:
			t.Exit = hop.Node
			inUse[strings.ToLower(hop.Node)] = true
		}
	}
	for _, n := range hop.Order {
		c := byName[strings.ToLower(n)]
		e := TraceExit{Node: n, Self: c.Self, Hop: nextHops[strings.ToLower(n)], Reachable: c.Up}
		if e.Hop {
			e.Node = ruleSpelling(rules, n)
		}
		switch {
		case inUse[strings.ToLower(n)] && len(t.Shared) > 0:
			e.Role = "shares"
		case inUse[strings.ToLower(n)]:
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
	switch {
	case hop.Drop:
		t.Kind = "drop"
		for _, e := range t.Exits {
			if e.Hop && !e.Reachable {
				step("%s is no node of the mesh, and no interface or next hop of %s's host.", e.Node, p.self)
			}
		}
		step("No exit is usable now: the traffic is dropped, never sent through %s's default route instead.", p.self)
	case len(t.Shared) > 0:
		step("Shared by %s: each client stays on one of them (by its user name, or a routed host by its address). Pick a login to see one client's.", strings.Join(t.Shared, ", "))
	case hop.NextHop != "":
		step("In use: %s of %s's host (a vpnGateway naming no node).", hop.NextHop, p.self)
	case hop.Host:
		if internet {
			t.Kind = "host"
			step("In use: %s's own default route.", p.self)
		} else {
			t.Kind = "host"
			step("In use: %s itself, its host's routes.", p.self)
		}
		if m.HostRoute != nil {
			r := m.HostRoute(addr)
			t.Host = &r
			step("%s", describeHostRoute(p.self, r))
		}
	default:
		same := 0
		for _, c := range cands {
			if !c.Self && c.Spec == byName[strings.ToLower(hop.Node)].Spec {
				same++
			}
		}
		if sub.Key != "" && (t.Mode == policy.Balance || t.Mode == "" && !internet && same > 1) {
			if sub.Note != "" {
				step("This client's share: %s (%s).", hop.Node, sub.Note)
			} else {
				step("This client's share: %s (by the user name).", hop.Node)
			}
		}
		if s, ok := p.node(hop.Node); ok {
			step("In use: %s. %s", s.Name, pathStep(p.self, s))
		}
	}
	if internet && t.Kind == "internet" && m.HostRoute != nil {
		// The host's specific routes come before the internet exit.
		if r := m.HostRoute(addr); r.Error == "" && r.Prefix != "" && r.Prefix != "default" {
			t.Kind, t.Exit, t.Shared, t.Host = "host", p.self, nil, &r
			for i := range t.Exits {
				if t.Exits[i].Role == "in use" || t.Exits[i].Role == "shares" {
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
				step("%s came back less than TUNNEL_FAILBACK_HOLD (%s) ago: it takes clients again after that, so a flapping node does not move them back and forth.", e.Node, m.Cfg.Dur("TUNNEL_FAILBACK_HOLD"))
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

// shared returns the nodes that take some clients for a destination when
// no particular client is asked for (key ""): a balance rule, or several
// nodes offering the most specific network without a rule.
func (p *Planner) shared(h *Hop, byName map[string]policy.Candidate, key string) []string {
	if key != "" || h.Drop {
		return nil
	}
	ok := func(n string) bool { c := byName[strings.ToLower(n)]; return c.Up && c.Settled }
	var out []string
	mode := ""
	if h.Rule != "" {
		if r, err := policy.ParseRule(h.Rule); err == nil {
			mode = r.Mode
		}
	}
	switch {
	case mode == policy.Balance:
		for _, n := range h.Order {
			if ok(n) {
				out = append(out, n)
			}
		}
	case h.Rule == "" && h.Prefix.Bits() > 0:
		// The first group of equally specific candidates with a usable one.
		for i := 0; i < len(h.Order); {
			spec := byName[strings.ToLower(h.Order[i])].Spec
			j := i
			var group []string
			self := false
			for j < len(h.Order) && byName[strings.ToLower(h.Order[j])].Spec == spec {
				if ok(h.Order[j]) {
					group = append(group, h.Order[j])
					self = self || byName[strings.ToLower(h.Order[j])].Self
				}
				j++
			}
			if len(group) > 0 {
				if !self {
					out = group
				}
				break
			}
			i = j
		}
	}
	if len(out) < 2 {
		return nil
	}
	return out
}

// ruleSpelling returns a name as the rules write it (candidates have it
// lower-cased).
func ruleSpelling(rules []policy.Rule, name string) string {
	for _, r := range rules {
		for _, n := range r.Nodes {
			if strings.EqualFold(n, name) {
				return n
			}
		}
	}
	return name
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
	key := ""
	for _, s := range m.Nodes() {
		if strings.EqualFold(s.Name, q.From) {
			key = s.Key
		}
	}
	switch {
	case d.Export == "" && isPrivate(netip.PrefixFrom(dst, 32)) && spec(exports, netip.MustParsePrefix("0.0.0.0/0")) == 0:
		d.Reason = "its 0.0.0.0/0 is the internet only: private addresses only where it exports them"
	case d.Export == "":
		d.Reason = "it offers no network containing " + dst.String()
	case !m.aclAllows(q.From, key):
		d.Reason = "its TUNNEL_EXPORT_ACL does not name " + q.From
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
