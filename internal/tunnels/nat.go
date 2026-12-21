package tunnels

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"vpngw/internal/config"
	"vpngw/internal/mesh"
	"vpngw/internal/policy"
)

// NAT along the way: with which source address traffic reaches its
// destination ("seen as"), hop by hop. The node that translates answers
// for its translation: the ingress node for the domain proxy and for its
// NAT into the mesh (from the other node's record: the sources it takes as
// they are), the delivering node for its masquerade (from its own routing
// and ROUTED_SOURCES, the same the firewall's sets routed_src and
// local_nets hold). The translations, as docs/addressing.md tells them:
//
//  1. dnat: the domain proxy's pool address to the real one (ingress);
//  2. overlay: into the mesh, to the ingress node's overlay address, unless
//     the other node lists the source in ROUTED_SOURCES (then routed);
//  3. masquerade: at the delivering node, to its address on the outgoing
//     interface, unless the source as it arrives is in its ROUTED_SOURCES
//     and the destination one of its own networks (then routed); the
//     internet always;
//  4. none: a host routed through the ingress node and delivered by that
//     node's host routes is not translated by vpngw (the host's gateway or
//     an upstream router must, for the internet).

// Source is where a client's traffic starts: a live session's address, the
// range a login would get its address from, or a routed host.
type Source struct {
	Prefix netip.Prefix `json:"prefix"`
	Proto  string       `json:"proto,omitempty"` // the protocol, when the ranges differ by protocol
	Live   bool         `json:"live,omitempty"`  // a live session's address
	Host   bool         `json:"host,omitempty"`  // a host routed through the ingress node (it comes from its LAN)
}

func (s Source) String() string { return addrOrPrefix(s.Prefix) }

// Translation is one hop's change of the source (or, for dnat, the
// destination).
type Translation struct {
	Node string `json:"node"`
	// Kind: dnat (domain proxy), overlay (NAT into the mesh), masquerade,
	// routed (kept as it is where NAT would be), none (vpngw does not
	// translate it).
	Kind string `json:"kind"`
	From string `json:"from,omitempty"`
	To   string `json:"to,omitempty"`  // "" for a masquerade whose address is not known here
	Dev  string `json:"dev,omitempty"` // masquerade: the outgoing interface
	Why  string `json:"why"`
}

// SeenAs is how one source of a client reaches a destination through one
// exit.
type SeenAs struct {
	Source string `json:"source"` // the client's address or range
	Proto  string `json:"proto,omitempty"`
	Live   bool   `json:"live,omitempty"`
	Exit   string `json:"exit,omitempty"` // the delivering node
	// Arrives is the source as it reaches the exit.
	Arrives string `json:"arrives,omitempty"`
	// Addr is what the destination sees: an address or a range; "" when
	// not known (the exit could not be asked).
	Addr   string        `json:"addr,omitempty"`
	Routed bool          `json:"routed,omitempty"` // the destination sees the client's own address
	Done   bool          `json:"done,omitempty"`   // the exit's part is known
	Chain  []Translation `json:"chain"`
	// LAN is the route the destination's routers need for the replies
	// when it is routed ("10.240.0.0/20 via 10.210.0.1").
	LAN string `json:"lan,omitempty"`
	// NoReturn: the exit keeps the source but does not route it back into
	// the ingress node's interface (connections from its LAN to the source
	// fail; replies to the client's own connections follow conntrack).
	NoReturn bool   `json:"no_return,omitempty"`
	Note     string `json:"note,omitempty"`
}

// SourceDelivery is how a delivering node handles one source.
type SourceDelivery struct {
	Src         string      `json:"src"` // as it arrives
	Translation Translation `json:"translation"`
	Addr        string      `json:"addr,omitempty"` // what the destination sees
	Kept        bool        `json:"kept,omitempty"`
	LAN         string      `json:"lan,omitempty"`
	NoReturn    bool        `json:"no_return,omitempty"`
	Note        string      `json:"note,omitempty"`
}

func addrOrPrefix(p netip.Prefix) string {
	if p.Bits() == 32 {
		return p.Addr().String()
	}
	return p.String()
}

func parseSource(s string) (netip.Prefix, bool) {
	if p, err := netip.ParsePrefix(s); err == nil && p.Addr().Is4() {
		return p.Masked(), true
	}
	if a, err := netip.ParseAddr(s); err == nil && a.Is4() {
		return netip.PrefixFrom(a, 32), true
	}
	return netip.Prefix{}, false
}

func joinPrefixes(ps []netip.Prefix) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = addrOrPrefix(p)
	}
	return strings.Join(s, ", ")
}

// covered reports whether all of p is in ps.
func covered(ps []netip.Prefix, p netip.Prefix) bool {
	return len(policy.Subtract([]netip.Prefix{p}, ps)) == 0
}

// PoolSources are the sources of clients with addresses from pools:
// group (a group's vpnPool, every protocol) when valid, else the site's
// ranges of the enabled protocols, one line per protocol when they differ.
func PoolSources(cfg *config.Config, group netip.Prefix) []Source {
	if group.IsValid() {
		return []Source{{Prefix: group.Masked()}}
	}
	pools := cfg.Pools()
	var protos []string
	for _, p := range config.Protocols {
		if cfg.Bool("ENABLE_" + strings.ToUpper(p)) {
			protos = append(protos, p)
		}
	}
	if len(protos) == 0 {
		protos = config.Protocols
	}
	same := true
	for _, p := range protos[1:] {
		same = same && fmt.Sprint(pools[p]) == fmt.Sprint(pools[protos[0]])
	}
	var out []Source
	for _, p := range protos {
		for _, r := range pools[p] {
			s := Source{Prefix: r.Masked()}
			if !same {
				s.Proto = p
			}
			out = append(out, s)
		}
		if same {
			break
		}
	}
	return out
}

// overlayAddr is this node's overlay address.
func (m *Manager) overlayAddr() netip.Addr {
	for _, n := range m.Nodes() {
		if n.Self && n.Addr.IsValid() {
			return n.Addr
		}
	}
	p, _ := m.NodeAddress()
	return p.Addr()
}

func (m *Manager) nodeByName(name string) (mesh.NodeStatus, bool) {
	for _, n := range m.Nodes() {
		if strings.EqualFold(n.Name, name) {
			return n, true
		}
	}
	return mesh.NodeStatus{}, false
}

// intoMesh is this node's part for src sent into the mesh to node to: its
// NAT to the overlay address, unless to takes the source as it is. A range
// listed only in part gives two lines.
func (m *Manager) intoMesh(base SeenAs, src netip.Prefix, to mesh.NodeStatus) []SeenAs {
	self := m.SiteName()
	var out []SeenAs
	kept := intersect(to.Sources.Routed, src)
	if len(kept) > 0 {
		s := base
		s.Chain = append(append([]Translation{}, base.Chain...), Translation{Node: self, Kind: "routed", From: joinPrefixes(kept), To: joinPrefixes(kept),
			Why: fmt.Sprintf("%s lists it in its ROUTED_SOURCES: %s sends it into the mesh as it is", to.Name, self)})
		s.Source, s.Arrives = joinPrefixes(kept), joinPrefixes(kept)
		out = append(out, s)
	}
	if rest := policy.Subtract([]netip.Prefix{src}, to.Sources.Routed); len(rest) > 0 {
		s := base
		ov := m.overlayAddr().String()
		s.Chain = append(append([]Translation{}, base.Chain...), Translation{Node: self, Kind: "overlay", From: joinPrefixes(rest), To: ov,
			Why: fmt.Sprintf("%s does not list it in its ROUTED_SOURCES: %s translates it to its overlay address", to.Name, self)})
		s.Source, s.Arrives = joinPrefixes(rest), ov
		out = append(out, s)
	}
	return out
}

// deliverSource is this node's part for traffic from src (as it arrives;
// from the node named from, or from this node's own clients and LAN) that
// its host sends to dst. lan: src comes from this host's LAN (a host
// routed through it).
func (m *Manager) deliverSource(src netip.Prefix, dst netip.Addr, from string, lan bool) SourceDelivery {
	self := m.SiteName()
	d := SourceDelivery{Src: addrOrPrefix(src)}
	public := !isPrivate(netip.PrefixFrom(dst, 32))
	var dev string
	var addr netip.Addr
	if m.HostSource != nil {
		dev, addr = m.HostSource(dst)
	}
	if dev == "lo" && m.HostRoute != nil {
		// dst is this host's own address (an export's first host): the
		// interface of its network.
		if r := m.HostRoute(dst); r.Dev != "" && r.Dev != "lo" {
			dev = r.Dev
		}
	}
	if strings.HasPrefix(dev, "gp-") {
		next := dev
		for _, n := range m.Nodes() {
			if n.Iface == dev {
				next = n.Name
			}
		}
		d.Translation = Translation{Node: self, Kind: "overlay", From: d.Src, To: m.overlayAddr().String(),
			Why: fmt.Sprintf("%s's host routes %s into the mesh again (to %s): translated to %s's overlay address unless %s lists the source", self, dst, next, self, next)}
		d.Addr = d.Translation.To
		d.Note = "the traffic goes on to " + next + ", which may translate it again"
		return d
	}
	if lan {
		d.Translation = Translation{Node: self, Kind: "none", From: d.Src, To: d.Src, Dev: dev,
			Why: fmt.Sprintf("a host routed through %s, sent on by its host's routes: vpngw does not translate it", self)}
		d.Addr, d.Kept = d.Src, true
		if public {
			d.Note = "the internet needs a public address: the host's default gateway or an upstream router must translate it"
		}
		return d
	}
	local := false
	for _, n := range m.localNets() {
		if n.Bits() > 0 && n.Contains(dst) {
			local = true
		}
	}
	listed := m.Cfg.RoutedSources()
	if local && covered(listed, src) {
		d.Kept, d.Addr = true, d.Src
		d.Translation = Translation{Node: self, Kind: "routed", From: d.Src, To: d.Src, Dev: dev,
			Why: fmt.Sprintf("in ROUTED_SOURCES of %s, and %s is one of its own networks: no masquerade", self, dst)}
		var ranges []netip.Prefix
		for _, l := range listed {
			if l.Overlaps(src) {
				ranges = append(ranges, l.Masked())
			}
		}
		if addr.IsValid() {
			d.LAN = fmt.Sprintf("%s via %s", joinPrefixes(ranges), addr)
			if dev != "" {
				d.LAN += " (" + self + "'s address on " + dev + ")"
			}
		}
		if from != "" && !strings.EqualFold(from, self) {
			d.NoReturn = true
			if n, ok := m.nodeByName(from); ok {
				for _, r := range m.SourceRoutes() {
					if r.Dev == n.Iface && r.Prefix.Overlaps(src) {
						d.NoReturn = false
					}
				}
			}
		}
		return d
	}
	why := ""
	switch {
	case public:
		why = "the internet is always translated by the node that sends it out"
	case !local:
		why = fmt.Sprintf("%s is not one of %s's own networks (exports, TUNNEL_LOCAL_NETWORKS)", dst, self)
	default:
		why = fmt.Sprintf("not in ROUTED_SOURCES of %s", self)
	}
	d.Translation = Translation{Node: self, Kind: "masquerade", From: d.Src, Dev: dev, Why: why}
	if addr.IsValid() {
		d.Translation.To, d.Addr = addr.String(), addr.String()
	}
	if public {
		d.Note = "an upstream router may translate it again"
	}
	return d
}

// finish adds the exit's part to s.
func finish(s SeenAs, d SourceDelivery) SeenAs {
	s.Chain = append(append([]Translation{}, s.Chain...), d.Translation)
	s.Addr, s.Routed, s.LAN, s.NoReturn, s.Done = d.Addr, d.Kept && d.Translation.Kind != "none", d.LAN, d.NoReturn, true
	if d.Translation.Kind == "none" && d.Addr == s.Source {
		s.Routed = true
	}
	if d.Note != "" {
		s.Note = d.Note
	}
	return s
}

// ingressSeen is this node's part (the ingress) for traffic of src to dst
// through exit (a node's name; this node: its host). Lines for this node's
// own delivery are complete; for another node's they wait for its answer
// (deliver), unless toNode (dst is that node's own address).
func (m *Manager) ingressSeen(src Source, dst netip.Addr, exit string, domain, toNode bool) []SeenAs {
	self := m.SiteName()
	base := SeenAs{Source: src.String(), Proto: src.Proto, Live: src.Live, Exit: exit, Chain: []Translation{}}
	if domain {
		base.Chain = append(base.Chain, Translation{Node: self, Kind: "dnat", From: "its VPN_DOMAIN_POOL address", To: dst.String(),
			Why: "the domain proxy: the client connects to the address it got for the name, " + self + " translates it to the real one"})
	}
	if exit == "" || strings.EqualFold(exit, self) {
		base.Exit = self
		base.Arrives = base.Source
		return []SeenAs{finish(base, m.deliverSource(src.Prefix, dst, "", src.Host))}
	}
	n, ok := m.nodeByName(exit)
	if !ok {
		base.Note = exit + " is not a node this one knows"
		return []SeenAs{base}
	}
	base.Exit = n.Name
	out := m.intoMesh(base, src.Prefix, n)
	if toNode {
		for i := range out {
			out[i].Addr, out[i].Done, out[i].Routed = out[i].Arrives, true, out[i].Arrives == out[i].Source
			out[i].Note = n.Name + " itself answers"
		}
	}
	return out
}

// recordSeen completes a line from the exit's record when the exit is not
// asked (ways of a client): kept when the source as it arrives is in its
// ROUTED_SOURCES and the network one of its exports, else masqueraded to
// an address of it this node does not know.
func recordSeen(s SeenAs, n mesh.NodeStatus, internet bool) SeenAs {
	if s.Done {
		return s
	}
	arr, ok := parseSource(s.Arrives)
	if !ok {
		return s
	}
	if !internet && covered(n.Sources.Routed, arr) {
		return finish(s, SourceDelivery{Src: s.Arrives, Kept: true, Addr: s.Arrives,
			Translation: Translation{Node: n.Name, Kind: "routed", From: s.Arrives, To: s.Arrives, Why: "in ROUTED_SOURCES of " + n.Name + ", towards its exported network"}})
	}
	why := "not in ROUTED_SOURCES of " + n.Name
	if internet {
		why = "the internet is always translated by the node that sends it out"
	}
	d := finish(s, SourceDelivery{Src: s.Arrives, Translation: Translation{Node: n.Name, Kind: "masquerade", From: s.Arrives, Why: why}})
	d.Note = "its address towards the network: ask a destination in Trace for it"
	return d
}

// waysSeen fills in, for every route of a client's ways, how each source
// is seen there (from the records; a destination in Trace asks the exits).
func (m *Manager) waysSeen(up *UserPaths, srcs []Source) {
	for i := range up.Routes {
		r := &up.Routes[i]
		if r.Drop || r.Exit == "" {
			continue
		}
		dst := netip.MustParseAddr("1.1.1.1")
		if !r.Internet && len(r.Networks) > 0 {
			if p, err := netip.ParsePrefix(r.Networks[0]); err == nil {
				dst = p.Masked().Addr().Next()
			}
		} else if p, err := netip.ParsePrefix(r.Prefix); err == nil && p.Bits() > 0 {
			dst = p.Masked().Addr().Next()
		}
		n, remote := m.nodeByName(r.Exit)
		remote = remote && !n.Self
		r.Seen = []SeenAs{}
		for _, src := range srcs {
			for _, s := range m.ingressSeen(src, dst, r.Exit, false, false) {
				if remote {
					s = recordSeen(s, n, r.Internet)
				}
				r.Seen = append(r.Seen, s)
			}
		}
	}
}

// traceSeen fills in how the trace's sources reach its destination.
func (m *Manager) traceSeen(sub Subject, t *Trace, dst netip.Addr) {
	if t.Access == "blocked" || t.Kind == "drop" {
		return
	}
	var exits []string
	switch {
	case t.Kind == "host" || t.Via != "" || strings.EqualFold(t.Exit, t.Node):
		exits = []string{t.Node}
	case len(t.Shared) > 0:
		exits = t.Shared
	case t.Exit != "":
		exits = []string{t.Exit}
	}
	t.Sources = sub.Sources
	t.SeenAs = []SeenAs{}
	for _, e := range exits {
		for _, src := range sub.Sources {
			t.SeenAs = append(t.SeenAs, m.ingressSeen(src, dst, e, t.Domain, t.Kind == "node")...)
		}
	}
}

// pendingSources are the sources (as they arrive) exit still has to tell
// about.
func pendingSources(seen []SeenAs, exit string) []string {
	var out []string
	have := map[string]bool{}
	for _, s := range seen {
		if strings.EqualFold(s.Exit, exit) && !s.Done && s.Arrives != "" && !have[s.Arrives] {
			have[s.Arrives] = true
			out = append(out, s.Arrives)
		}
	}
	sort.Strings(out)
	return out
}

// completeSeen adds an exit's answer (or why it could not be asked) to the
// lines waiting for it.
func completeSeen(seen []SeenAs, exit string, ds []SourceDelivery, errText string) {
	by := map[string]SourceDelivery{}
	for _, d := range ds {
		by[d.Src] = d
	}
	for i := range seen {
		s := &seen[i]
		if !strings.EqualFold(s.Exit, exit) || s.Done {
			continue
		}
		if d, ok := by[s.Arrives]; ok {
			*s = finish(*s, d)
			continue
		}
		switch {
		case errText != "":
			s.Note = "not asked: " + errText
		default:
			s.Note = exit + " did not tell (it does not take the traffic, or runs another version)"
		}
	}
}

// seenTimeout bounds asking another node how it delivers a session's
// traffic (the session page asks for every destination at once).
const seenTimeout = 2 * time.Second

// SeenFrom tells how src, a client of this node, reaches dst through exit
// (a node's name; "" or this node: its host's routes): this node's part,
// and the exit's asked through the mesh. domain: dst was reached through
// the domain proxy.
func (m *Manager) SeenFrom(ctx context.Context, src Source, dst netip.Addr, exit string, domain bool) []SeenAs {
	toNode := false
	n, known := m.nodeByName(exit)
	if known && n.Addr == dst {
		toNode = true
	}
	seen := m.ingressSeen(src, dst, exit, domain, toNode)
	pend := pendingSources(seen, exit)
	if len(pend) == 0 || !known {
		return seen
	}
	ctx, cancel := context.WithTimeout(ctx, seenTimeout)
	defer cancel()
	b, _ := json.Marshal(deliverQuery{Dst: dst.String(), From: m.SiteName(), Srcs: pend})
	var d Delivery
	why := ""
	if err := m.query(ctx, n.Key, "deliver", b, &d); err != nil {
		why = err.Error()
	} else if !d.Accepts {
		why = n.Name + " does not take it: " + d.Reason
	}
	completeSeen(seen, n.Name, d.Sources, why)
	return seen
}

// natQuery is the body of "nat": the asker's sources as they arrive here.
type natQuery struct {
	From string   `json:"from"`
	Srcs []string `json:"srcs"`
}

// NATInfo is a node's answer to "nat": per export how it delivers the
// asker's sources, its ROUTED_SOURCES, what its LAN routers need for them,
// and the routes it has back into the other nodes.
type NATInfo struct {
	Node     string        `json:"node"`
	Error    string        `json:"error,omitempty"` // it could not be asked
	Exports  []NATExport   `json:"exports"`
	Routed   []string      `json:"routed"`
	LAN      []NATLANRoute `json:"lan"`
	Returns  []NATReturn   `json:"returns"`
	Problems []string      `json:"problems"` // its ROUTED_SOURCES problems
}

// NATExport is how a node delivers the asker's sources to one export.
type NATExport struct {
	Prefix  string           `json:"prefix"`
	Dev     string           `json:"dev,omitempty"`
	Addr    string           `json:"addr,omitempty"` // the address it masquerades to
	Accepts bool             `json:"accepts"`
	Sources []SourceDelivery `json:"sources"`
}

// NATLANRoute is a route a LAN router needs: Sources via Via.
type NATLANRoute struct {
	Sources  []string `json:"sources"`
	Via      string   `json:"via"`
	Dev      string   `json:"dev"`
	Networks []string `json:"networks"`
}

// NATReturn is a route of a listed source into another node.
type NATReturn struct {
	Prefix string `json:"prefix"`
	Dev    string `json:"dev"`
	Node   string `json:"node"`
}

// exportProbe is the address standing for an export: its first host, a
// public one for the internet.
func exportProbe(p netip.Prefix) netip.Addr {
	if p.Bits() == 0 {
		return netip.MustParseAddr("1.1.1.1")
	}
	return p.Masked().Addr().Next()
}

// localNAT answers "nat".
func (m *Manager) localNAT(q natQuery) NATInfo {
	self := m.SiteName()
	info := NATInfo{Node: self, Exports: []NATExport{}, Routed: prefixStrings(m.Cfg.RoutedSources()), LAN: []NATLANRoute{}, Returns: []NATReturn{},
		Problems: m.RoutedProblems()}
	if info.Problems == nil {
		info.Problems = []string{}
	}
	key := ""
	if n, ok := m.nodeByName(q.From); ok {
		key = n.Key
	}
	own := strings.EqualFold(q.From, self)
	for _, e := range m.Exports() {
		x := NATExport{Prefix: e.String(), Sources: []SourceDelivery{}, Accepts: own || m.aclAllows(q.From, key)}
		probe := exportProbe(e)
		if m.HostSource != nil {
			dev, addr := m.HostSource(probe)
			x.Dev = dev
			if addr.IsValid() {
				x.Addr = addr.String()
			}
		}
		if x.Accepts {
			for _, s := range q.Srcs {
				if p, ok := parseSource(s); ok {
					d := m.deliverSource(p, probe, q.From, false)
					d.Src = s
					x.Sources = append(x.Sources, d)
				}
			}
		}
		info.Exports = append(info.Exports, x)
	}
	for _, l := range m.LANRoutes(m.HostSource) {
		info.LAN = append(info.LAN, NATLANRoute{Sources: prefixStrings(l.Sources), Via: l.Via.String(), Dev: l.Dev, Networks: prefixStrings(l.Networks)})
	}
	for _, r := range m.SourceRoutes() {
		info.Returns = append(info.Returns, NATReturn{Prefix: r.Prefix.String(), Dev: r.Dev, Node: r.Node})
	}
	return info
}

// NAT asks every reachable node (this one included) in parallel how it
// delivers this node's sources (as they arrive there) to its exports.
func (m *Manager) NAT(ctx context.Context) []NATInfo {
	nodes := m.Nodes()
	if len(nodes) == 0 {
		nodes = []mesh.NodeStatus{{Name: m.SiteName(), Self: true}}
	}
	srcs := m.ownSources()
	out := make([]NATInfo, len(nodes))
	var wg sync.WaitGroup
	for i, n := range nodes {
		out[i] = NATInfo{Node: n.Name, Exports: []NATExport{}, Routed: []string{}, LAN: []NATLANRoute{}, Returns: []NATReturn{}, Problems: []string{}}
		if !n.Self && !n.Reachable {
			out[i].Error = "unreachable"
			continue
		}
		var asks []string
		have := map[string]bool{}
		for _, s := range srcs {
			for _, a := range m.arrivals(s, n) {
				if !have[a] {
					have[a] = true
					asks = append(asks, a)
				}
			}
		}
		wg.Add(1)
		go func(i int, n mesh.NodeStatus) {
			defer wg.Done()
			b, _ := json.Marshal(natQuery{From: m.SiteName(), Srcs: asks})
			var got NATInfo
			if err := m.query(ctx, n.Key, "nat", b, &got); err != nil {
				out[i].Error = err.Error()
				return
			}
			got.Node = n.Name
			out[i] = got
		}(i, n)
	}
	wg.Wait()
	return out
}

// ownSources are this node's clients and routed hosts: its pools in use and
// TUNNEL_TRANSIT_SOURCES.
func (m *Manager) ownSources() []Source {
	src := m.Sources()
	var out []Source
	for _, p := range src.Pools {
		out = append(out, Source{Prefix: p})
	}
	for _, p := range src.Transit {
		out = append(out, Source{Prefix: p, Host: true})
	}
	return out
}

// arrivals are the addresses src reaches node n with.
func (m *Manager) arrivals(src Source, n mesh.NodeStatus) []string {
	if n.Self {
		return []string{src.String()}
	}
	var out []string
	for _, s := range m.intoMesh(SeenAs{}, src.Prefix, n) {
		out = append(out, s.Arrives)
	}
	return out
}

// ExportSeen tells how this node's sources reach export p of node n, with
// n's answer to "nat" (nil: not asked).
func (m *Manager) ExportSeen(n mesh.NodeStatus, p netip.Prefix, info *NATInfo) []SeenAs {
	out := []SeenAs{}
	probe := exportProbe(p)
	for _, src := range m.ownSources() {
		if n.Self {
			s := m.ingressSeen(src, probe, "", false, false)
			for i := range s {
				s[i].Source = src.String()
			}
			out = append(out, s...)
			continue
		}
		seen := m.ingressSeen(src, probe, n.Name, false, false)
		switch {
		case info == nil:
			for i := range seen {
				seen[i] = recordSeen(seen[i], n, p.Bits() == 0)
			}
		case info.Error != "":
			completeSeen(seen, n.Name, nil, info.Error)
		default:
			var ds []SourceDelivery
			for _, x := range info.Exports {
				if x.Prefix == p.String() {
					ds = x.Sources
				}
			}
			completeSeen(seen, n.Name, ds, "")
		}
		out = append(out, seen...)
	}
	return out
}

// ReturnProblems are the nodes that keep this node's sources but cannot
// route them back here: another node announces the same addresses (from
// the records; the node itself reports it as a ROUTED_SOURCES problem).
func (m *Manager) ReturnProblems() []string {
	nodes := m.Nodes()
	own := m.ownSources()
	var out []string
	for _, x := range nodes {
		if x.Self {
			continue
		}
		for _, l := range x.Sources.Routed {
			for _, s := range own {
				if !l.Overlaps(s.Prefix) {
					continue
				}
				var others []string
				for _, o := range nodes {
					if o.Self || strings.EqualFold(o.Name, x.Name) {
						continue
					}
					for _, q := range append(append([]netip.Prefix{}, o.Sources.Pools...), o.Sources.Transit...) {
						if q.Overlaps(s.Prefix) && q.Overlaps(l) {
							others = append(others, o.Name)
							break
						}
					}
				}
				if len(others) > 0 {
					out = append(out, fmt.Sprintf("%s keeps %s as it is but cannot route it back here: %s announces the same addresses. Replies to this node's clients still come back; connections from %s's LAN to them do not. Give the nodes different ranges.",
						x.Name, s, strings.Join(others, ", "), x.Name))
				}
			}
		}
	}
	return out
}
