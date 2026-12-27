package firewall

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"strings"
)

// Policy routing of VPN client traffic and of hosts routed through this
// node. Each class of clients whose traffic goes the same ways — a route
// set: for every network of the mesh the node it leaves through, and the
// exit for the internet — has a mark (markBase | index) and two tables.
// Sessions get their set's mark (sessmark); routed hosts all get theirs
// (chain transit_mark). The rules only match marked packets, so the host's own traffic
// is never affected:
//
//	15010+i  fwmark markBase+i       lookup 15100+i   the set's networks of the mesh
//	15250    fwmark markBase/mask    lookup main suppress_prefixlength 0   the host's specific routes
//	15250+i  fwmark markBase+i       lookup 15300+i   the set's internet exit (default route)
//	(no match)                       main             the host's default gateway
//
// markBase alone (index 0) has no tables: the host's routes (this site's
// own networks, clients without any mesh route).
//
// Connections that sites open through this node carry a conntrack mark per
// tunnel interface (replyMark | i, map tunmark); their replies go back into
// the tunnel they came from, whatever the source address was:
//
//	15500+i fwmark replyMark+i   lookup 15500+i                  default dev gp-<site>
const (
	markMask       = 0xffff0000
	ruleSetBase    = 15010
	ruleMain       = 15250
	ruleDefBase    = 15250
	ruleReplyBase  = 15500
	ruleLast       = 15999
	tableSetBase   = 15100
	tableDefBase   = 15300
	tableReplyBase = 15500
	maxSets        = 199
	replyMark      = 0x76680000
)

// Route is where traffic for a network goes, for one class of clients.
type Route struct {
	Prefix netip.Prefix // 0.0.0.0/0: the internet (default route)
	Dev    string       // interface: a node's TUN, or one named by vpnGateway
	Via    netip.Addr   // next hop (vpnGateway given as an address)
	Tunnel bool         // into the mesh: the node translates the clients itself
	Host   bool         // the host's routes
	Drop   bool         // no usable exit: dropped, never sent elsewhere
	Node   string       // the exit node (status)
}

// target is what the route means, independent of the interface existing.
func (r Route) target() string {
	switch {
	case r.Drop:
		return "drop"
	case r.Host:
		return "host"
	case r.Via.IsValid():
		return "via " + r.Via.String() + " " + r.Dev
	default:
		return "dev " + r.Dev
	}
}

// Exit names where the route leads, for people and caches.
func (r Route) Exit() string {
	switch {
	case r.Node != "":
		return r.Node
	case r.Via.IsValid():
		return r.Via.String()
	default:
		return r.Dev
	}
}

// Planner decides the routes of clients with a vpnGateway ("" = none).
type Planner interface {
	Routes(gateway string) []Route
}

// routeSet is a set of routes several clients share.
type routeSet struct {
	idx       int
	key       string
	routes    []Route
	installed map[string]string // "table prefix" → route arguments
	ruled     bool
}

func (s *routeSet) mark() uint32 {
	if s == nil {
		return markBase
	}
	return markBase + uint32(s.idx)
}

// keyOf names a set; "" is the host's routes.
func (s *routeSet) keyOf() string {
	if s == nil {
		return ""
	}
	return s.key
}

// setKey is the canonical form of routes; "" when all use the host's routes.
func setKey(routes []Route) string {
	var parts []string
	for _, r := range routes {
		if !r.Host {
			parts = append(parts, r.Prefix.Masked().String()+"="+r.target())
		}
	}
	if len(parts) == 0 {
		return ""
	}
	sort.Strings(parts)
	return strings.Join(parts, ";")
}

func (m *Manager) planner() Planner {
	if m.opt.Planner == nil {
		return nil
	}
	return m.opt.Planner()
}

// setFor returns the route set of a client, creating it (not installed
// yet); nil: the host's routes.
func (m *Manager) setFor(pl Planner, gateway string) *routeSet {
	if pl == nil {
		return nil
	}
	routes := pl.Routes(gateway)
	k := setKey(routes)
	if k == "" {
		return nil
	}
	if s, ok := m.sets[k]; ok {
		return s
	}
	used := map[int]bool{}
	for _, s := range m.sets {
		used[s.idx] = true
	}
	idx := 1
	for ; idx <= maxSets && used[idx]; idx++ {
	}
	if idx > maxSets {
		slog.Error("too many different route sets: this client uses the host's routes", "gateway", gateway, "sets", maxSets)
		return nil
	}
	s := &routeSet{idx: idx, key: k, routes: routes, installed: map[string]string{}}
	m.sets[k] = s
	return s
}

// routeArgs returns the ip route arguments for a route ("" = none).
func (m *Manager) routeArgs(r Route) string {
	p := r.Prefix.Masked().String()
	if r.Prefix.Bits() == 0 {
		p = "default"
	}
	switch {
	case r.Drop:
		return "unreachable " + p
	case r.Host:
		if r.Prefix.Bits() == 0 {
			return "" // no default: the host's
		}
		return "throw " + p // look further: the host's routes
	case r.Via.IsValid():
		if r.Dev != "" {
			return p + " via " + r.Via.String() + " dev " + r.Dev
		}
		return p + " via " + r.Via.String()
	case m.opt.DryRun || ifaceExists(r.Dev):
		return p + " dev " + r.Dev
	default:
		// An interface that is missing: dropped, not leaked via the
		// host's default gateway.
		return "unreachable " + p
	}
}

// installSets writes the routes and rules of the given sets (one ip batch).
// Routes are replaced every time: the kernel removes those of a TUN that
// went away, so they come back when it does.
//
// The exit table of a set also throws this site's own networks back to
// the host's routes: one marked backup that this host takes now, and for
// the others, which the steer chain already gives the host's mark, the
// throws keep them off the set's exit should a packet miss that rule
// (a set lookup can fail while a transaction commits, on kernels without
// "nft_set_rbtree: continue traversal if element is inactive"). Such a
// packet would leave through the exit's tunnel: the kernel then deletes
// its translated connection (the output interface changed), and the
// connection's next packet makes a new one, untranslated.
func (m *Manager) installSets(sets []*routeSet) {
	var b strings.Builder
	local := m.localNets()
	for _, s := range sets {
		mark := fmt.Sprintf("0x%x", s.mark())
		if !s.ruled {
			fmt.Fprintf(&b, "rule del priority %d\nrule del priority %d\n", ruleSetBase+s.idx, ruleDefBase+s.idx)
			fmt.Fprintf(&b, "rule add priority %d fwmark %s lookup %d\n", ruleSetBase+s.idx, mark, tableSetBase+s.idx)
			fmt.Fprintf(&b, "rule add priority %d fwmark %s lookup %d\n", ruleDefBase+s.idx, mark, tableDefBase+s.idx)
			s.ruled = true
		}
		want := map[string]string{}
		for _, p := range local {
			k := fmt.Sprintf("%d %s", tableDefBase+s.idx, p)
			want[k] = "throw " + p.String()
			fmt.Fprintf(&b, "route replace throw %s table %d\n", p, tableDefBase+s.idx)
		}
		for _, r := range s.routes {
			args := m.routeArgs(r)
			if args == "" {
				continue
			}
			tbl := tableSetBase + s.idx
			if r.Prefix.Bits() == 0 {
				tbl = tableDefBase + s.idx
			}
			k := fmt.Sprintf("%d %s", tbl, r.Prefix.Masked())
			want[k] = args
			fmt.Fprintf(&b, "route replace %s table %d\n", args, tbl)
		}
		for k, args := range s.installed {
			if _, ok := want[k]; !ok {
				tbl, _, _ := strings.Cut(k, " ")
				fmt.Fprintf(&b, "route del %s table %s\n", args, tbl)
			}
		}
		s.installed = want
	}
	if b.Len() > 0 {
		m.ipBatch(b.String())
	}
}

// removeSets deletes the rules and routes of sets no client uses.
func (m *Manager) removeSets(used map[string]bool) {
	var b strings.Builder
	for k, s := range m.sets {
		if used[k] {
			continue
		}
		fmt.Fprintf(&b, "rule del priority %d\nrule del priority %d\nroute flush table %d\nroute flush table %d\n",
			ruleSetBase+s.idx, ruleDefBase+s.idx, tableSetBase+s.idx, tableDefBase+s.idx)
		delete(m.sets, k)
	}
	if b.Len() > 0 {
		m.ipBatch(b.String())
	}
}

// ipBatch runs ip commands in one process, going on past errors (a rule
// to delete may be missing).
func (m *Manager) ipBatch(script string) {
	if _, err := m.run(context.Background(), "ip", script, "-4", "-force", "-batch", "-"); err != nil {
		slog.Debug("ip batch", "err", err)
	}
}

func (m *Manager) ip(args ...string) (string, error) {
	return m.run(context.Background(), "ip", "", append([]string{"-4"}, args...)...)
}

func ifaceExists(name string) bool {
	_, err := net.InterfaceByName(name)
	return err == nil
}

func (m *Manager) ensureRule(prio int, args ...string) error {
	p := fmt.Sprint(prio)
	_, _ = m.ip("rule", "del", "priority", p)
	_, err := m.ip(append([]string{"rule", "add", "priority", p}, args...)...)
	return err
}

// gateways returns the internet exits of routed hosts and of their domain
// proxy connections.
func (m *Manager) gateways() (transit, domains string) {
	if m.opt.TransitGateway != nil {
		transit = m.opt.TransitGateway()
	}
	domains = transit
	if m.opt.TransitDomainsGateway != nil {
		domains = m.opt.TransitDomainsGateway()
	}
	return transit, domains
}

// sync brings every client's marks, the route sets and the transit
// settings in line with the mesh: the sets are installed before any client
// is moved to them and removed after the last one left. Called with m.mu
// held.
func (m *Manager) sync() {
	pl := m.planner()
	used := map[string]bool{}
	var fresh []*routeSet
	use := func(s *routeSet) {
		if s != nil && !used[s.key] {
			used[s.key] = true
			fresh = append(fresh, s)
		}
	}
	type move struct {
		ip  netip.Addr
		set *routeSet
	}
	var moves []move
	for ip, st := range m.sessions {
		s := m.setFor(pl, st.gateway)
		use(s)
		if s.keyOf() != st.set {
			moves = append(moves, move{ip, s})
		}
	}
	srcs := m.transitSources()
	var hostSet, domSet *routeSet
	transitGw, domGw := m.gateways()
	ownDom := domGw != transitGw && m.opt.DomainPool.IsValid()
	if len(srcs) > 0 {
		hostSet = m.setFor(pl, transitGw)
		use(hostSet)
		if ownDom {
			domSet = m.setFor(pl, domGw)
			use(domSet)
		}
	}
	m.installSets(fresh)

	var b strings.Builder
	sort.Slice(moves, func(i, j int) bool { return moves[i].ip.Less(moves[j].ip) })
	for _, mv := range moves {
		fmt.Fprintf(&b, "delete element inet %s sessmark { %s }\n", table, mv.ip)
		fmt.Fprintf(&b, "add element inet %s sessmark { %s : 0x%x }\n", table, mv.ip, mv.set.mark())
	}
	var t strings.Builder
	fmt.Fprintf(&t, "flush chain inet %s transit_mark\n", table)
	if len(srcs) > 0 {
		fmt.Fprintf(&t, "add rule inet %s transit_mark meta mark set 0x%x\n", table, hostSet.mark())
		if ownDom {
			fmt.Fprintf(&t, "add rule inet %s transit_mark ip daddr @domain_pool meta mark set 0x%x\n", table, domSet.mark())
		}
	}
	t.WriteString(m.transitScript(srcs))
	// The sets are rewritten only when they change: a set that is flushed
	// and refilled can miss lookups while the transaction commits (see
	// installSets), and this runs every 30 seconds.
	transit := t.String()
	if transit != m.transitApplied {
		b.WriteString(transit)
	}
	if b.Len() == 0 {
		m.hostSet, m.domSet = hostSet, domSet
	} else if err := m.nft(b.String()); err == nil {
		m.transitApplied = transit
		for _, mv := range moves {
			st := m.sessions[mv.ip]
			if st.set != "" || st.moved {
				m.moves++
			}
			st.set, st.moved = mv.set.keyOf(), true
		}
		m.hostSet, m.domSet = hostSet, domSet
	}
	m.removeSets(m.usedSets())
	m.syncSourceRoutes()
}

// usedSets returns the sets clients are marked with now.
func (m *Manager) usedSets() map[string]bool {
	used := map[string]bool{}
	for _, st := range m.sessions {
		used[st.set] = true
	}
	used[m.hostSet.keyOf()] = true
	used[m.domSet.keyOf()] = true
	return used
}

// transitSources returns TUNNEL_TRANSIT_SOURCES.
func (m *Manager) transitSources() []netip.Prefix {
	if m.opt.TransitSources == nil {
		return nil
	}
	return m.opt.TransitSources()
}

// transitScript sets the transit sources, what sites may reach through
// this node, the reply marks and this site's own networks (part of the
// sync transaction), and updates Docker's FORWARD chain.
func (m *Manager) transitScript(srcs []netip.Prefix) string {
	var allows []Allowance
	if m.opt.Allowances != nil {
		allows = m.opt.Allowances()
	}
	var b strings.Builder
	fmt.Fprintf(&b, "flush set inet %s transit_src\nflush set inet %s site_allow\nflush map inet %s tunmark\nflush set inet %s local_nets\nflush set inet %s host_nets\nflush set inet %s routed_src\n",
		table, table, table, table, table, table)
	if local := m.localNets(); len(local) > 0 {
		fmt.Fprintf(&b, "add element inet %s local_nets { %s }\n", table, setElems(local))
	}
	if host := m.hostNets(); len(host) > 0 {
		fmt.Fprintf(&b, "add element inet %s host_nets { %s }\n", table, setElems(host))
	}
	if routed := m.routedSources(); len(routed) > 0 {
		fmt.Fprintf(&b, "add element inet %s routed_src { %s }\n", table, setElems(routed))
	}
	if len(allows) > 0 {
		fmt.Fprintf(&b, "add element inet %s site_allow { %s }\n", table, allowElems(allows))
		fmt.Fprintf(&b, "add element inet %s tunmark { %s }\n", table, m.syncReplies(allows))
	} else {
		m.syncReplies(nil)
	}
	if len(srcs) > 0 {
		fmt.Fprintf(&b, "add element inet %s transit_src { %s }\n", table, setElems(srcs))
	}
	sig := setElems(srcs) + "|" + allowElems(allows)
	if !m.opt.DryRun && sig != m.transitSig {
		m.transitSig = sig
		m.dockerTransit(srcs, allows)
	}
	return b.String()
}

// syncReplies keeps a routing table per tunnel interface that sites may
// reach through: replies to their connections go back into it. It returns
// the tunmark elements. Called with m.mu held.
func (m *Manager) syncReplies(allows []Allowance) string {
	want := map[string]bool{}
	for _, a := range allows {
		want[a.Dev] = true
	}
	for dev, idx := range m.replies {
		if !want[dev] {
			_, _ = m.ip("rule", "del", "priority", fmt.Sprint(ruleReplyBase+idx))
			_, _ = m.ip("route", "flush", "table", fmt.Sprint(tableReplyBase+idx))
			delete(m.replies, dev)
		}
	}
	devs := make([]string, 0, len(want))
	for dev := range want {
		devs = append(devs, dev)
	}
	sort.Strings(devs)
	var el []string
	for _, dev := range devs {
		idx, ok := m.replies[dev]
		if !ok {
			used := map[int]bool{}
			for _, i := range m.replies {
				used[i] = true
			}
			for idx = 1; used[idx]; idx++ {
			}
			m.replies[dev] = idx
		}
		mark := replyMark + uint32(idx)
		tbl := fmt.Sprint(tableReplyBase + idx)
		if !ok {
			// Once: deleting and adding it again every sync leaves the
			// replies without their rule in between.
			if err := m.ensureRule(ruleReplyBase+idx, "fwmark", fmt.Sprintf("0x%x", mark), "lookup", tbl); err != nil {
				slog.Warn("tunnel reply rule", "dev", dev, "err", err)
				delete(m.replies, dev) // tried again next sync
			}
		}
		if m.opt.DryRun || ifaceExists(dev) {
			_, _ = m.ip("route", "replace", "default", "dev", dev, "table", tbl)
		} else {
			_, _ = m.ip("route", "replace", "unreachable", "default", "table", tbl)
		}
		el = append(el, fmt.Sprintf("%q : 0x%x", dev, mark))
	}
	return strings.Join(el, ", ")
}

// routedSources returns ROUTED_SOURCES.
func (m *Manager) routedSources() []netip.Prefix {
	if m.opt.RoutedSources == nil {
		return nil
	}
	var out []netip.Prefix
	for _, p := range m.opt.RoutedSources() {
		out = append(out, p.Masked())
	}
	return out
}

// Routes of other nodes' routed sources live in the main table with their
// own metric and protocol, so the host's own routes win and they can be
// told apart (and flushed).
const (
	srcRouteMetric = 7667
	srcRouteProto  = 118
)

// syncSourceRoutes routes the sources other nodes announce and this node
// lists into those nodes' interfaces. They are replaced on every sync: the
// kernel drops the routes of a TUN that goes away. Called with m.mu held.
func (m *Manager) syncSourceRoutes() {
	want := map[netip.Prefix]string{}
	if m.opt.SourceRoutes != nil {
		for _, r := range m.opt.SourceRoutes() {
			if m.opt.DryRun || ifaceExists(r.Dev) {
				want[r.Prefix.Masked()] = r.Dev
			}
		}
	}
	if len(want) == 0 && len(m.srcRoutes) == 0 {
		return
	}
	var b strings.Builder
	for p := range m.srcRoutes {
		if _, ok := want[p]; !ok {
			fmt.Fprintf(&b, "route del %s metric %d proto %d\n", p, srcRouteMetric, srcRouteProto)
		}
	}
	ps := make([]netip.Prefix, 0, len(want))
	for p := range want {
		ps = append(ps, p)
	}
	sort.Slice(ps, func(i, j int) bool { return ps[i].String() < ps[j].String() })
	for _, p := range ps {
		fmt.Fprintf(&b, "route replace %s dev %s metric %d proto %d\n", p, want[p], srcRouteMetric, srcRouteProto)
	}
	m.ipBatch(b.String())
	m.srcRoutes = want
}

// SourceRoutes returns the routes of other nodes' routed sources installed
// now (prefix → interface).
func (m *Manager) SourceRoutes() map[netip.Prefix]string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[netip.Prefix]string, len(m.srcRoutes))
	for p, d := range m.srcRoutes {
		out[p] = d
	}
	return out
}

// HostNets returns the networks always routed by the host.
func (m *Manager) HostNets() []netip.Prefix { return policyAggregate(m.hostNets()) }

// localNets returns this site's own networks (never 0.0.0.0/0).
func (m *Manager) localNets() []netip.Prefix { return networksOf(m.opt.LocalNetworks) }

// hostNets returns those of them the host's routes always take.
func (m *Manager) hostNets() []netip.Prefix {
	if m.opt.HostNetworks == nil {
		return m.localNets()
	}
	return networksOf(m.opt.HostNetworks)
}

func networksOf(f func() []netip.Prefix) []netip.Prefix {
	if f == nil {
		return nil
	}
	var out []netip.Prefix
	for _, p := range f() {
		if p.Bits() > 0 {
			out = append(out, p.Masked())
		}
	}
	return out
}

// allowElems formats site_allow elements: "gp-dc1" . 10.6.0.0/16. A network
// inside another one of the same site is left out: interval elements of
// the set must not overlap (e.g. 10.6.0.0/16 next to 0.0.0.0/0).
func allowElems(allows []Allowance) string {
	el := make([]string, 0, len(allows))
	seen := map[string]bool{}
	for i, a := range allows {
		p := a.Prefix.Masked()
		covered := false
		for j, o := range allows {
			q := o.Prefix.Masked()
			if i != j && o.Dev == a.Dev && q.Bits() <= p.Bits() && q.Contains(p.Addr()) && (q.Bits() < p.Bits() || j < i) {
				covered = true // inside q (or the same as an earlier one)
				break
			}
		}
		if e := fmt.Sprintf("%q . %s", a.Dev, p); !covered && !seen[e] {
			seen[e] = true
			el = append(el, e)
		}
	}
	sort.Strings(el)
	return strings.Join(el, ", ")
}

// dockerTransit replaces the DOCKER-USER rules (comment vpngw-transit)
// that accept transit traffic into the tunnels, traffic from each tunnel
// into what its site may reach, and the replies.
func (m *Manager) dockerTransit(srcs []netip.Prefix, allows []Allowance) {
	ctx := context.Background()
	out, err := m.run(ctx, "iptables", "", "-w", "-S", "DOCKER-USER")
	if err != nil {
		return // no Docker
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "-A DOCKER-USER ") && strings.Contains(line, "vpngw-transit") {
			args := strings.Fields(strings.Replace(line, "-A ", "-D ", 1))
			_, _ = m.run(ctx, "iptables", "", append([]string{"-w"}, args...)...)
		}
	}
	for _, p := range srcs {
		for _, rule := range [][]string{
			{"-s", p.String(), "-o", "gp-+", "-m", "comment", "--comment", "vpngw-transit", "-j", "ACCEPT"},
			{"-d", p.String(), "-i", "gp-+", "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-m", "comment", "--comment", "vpngw-transit", "-j", "ACCEPT"},
		} {
			if _, err := m.run(ctx, "iptables", "", append([]string{"-w", "-I", "DOCKER-USER", "1"}, rule...)...); err != nil {
				slog.Warn("cannot add DOCKER-USER transit rule", "err", err)
			}
		}
	}
	for _, a := range allows {
		p := a.Prefix.Masked().String()
		for _, rule := range [][]string{
			{"-i", a.Dev, "-d", p, "-m", "comment", "--comment", "vpngw-transit", "-j", "ACCEPT"},
			{"-o", a.Dev, "-s", p, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-m", "comment", "--comment", "vpngw-transit", "-j", "ACCEPT"},
		} {
			if _, err := m.run(ctx, "iptables", "", append([]string{"-w", "-I", "DOCKER-USER", "1"}, rule...)...); err != nil {
				slog.Warn("cannot add DOCKER-USER exit rule", "err", err)
			}
		}
	}
}

// Reconcile re-evaluates every client's exits and re-applies the route
// sets, transit settings and NAT (after the mesh or the rules changed; also
// called periodically, which restores routes of interfaces that came
// back).
func (m *Manager) Reconcile() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sync()
}

// SessionMark returns the routing mark of a VPN session (for the gateway's
// own connections on its behalf, SO_MARK) and its internet exit ("" = the
// host).
func (m *Manager) SessionMark(ip netip.Addr) (uint32, string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, ok := m.sessions[ip]
	if !ok {
		return 0, ""
	}
	s := m.sets[st.set]
	return s.mark(), defaultExit(s)
}

// TransitDomainsMark returns the mark and internet exit for the domain
// proxy connections of routed hosts.
func (m *Manager) TransitDomainsMark() (uint32, string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.domSet
	if s == nil {
		s = m.hostSet
	}
	return s.mark(), defaultExit(s)
}

func defaultExit(s *routeSet) string {
	if s == nil {
		return ""
	}
	for _, r := range s.routes {
		if r.Prefix.Bits() == 0 && !r.Host {
			if r.Drop {
				return "none (" + r.Node + ")"
			}
			return r.Exit()
		}
	}
	return ""
}

// ExitClients counts VPN sessions per network and exit node.
func (m *Manager) ExitClients() map[netip.Prefix]map[string]int {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[netip.Prefix]map[string]int{}
	for _, st := range m.sessions {
		s := m.sets[st.set]
		if s == nil {
			continue
		}
		for _, r := range s.routes {
			if r.Drop || r.Host || r.Node == "" {
				continue
			}
			p := r.Prefix.Masked()
			if out[p] == nil {
				out[p] = map[string]int{}
			}
			out[p][r.Node]++
		}
	}
	return out
}

// Moves returns how often clients were moved to another exit (failover
// and failback) since start.
func (m *Manager) Moves() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.moves
}

// GatewayStatus returns the internet exits in use and whether their route
// is installed.
func (m *Manager) GatewayStatus() map[string]bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]bool{}
	for _, s := range m.sets {
		for _, r := range s.routes {
			if r.Prefix.Bits() != 0 || r.Host {
				continue
			}
			ok := !r.Drop && (r.Via.IsValid() || m.opt.DryRun || ifaceExists(r.Dev))
			out[r.Exit()] = out[r.Exit()] || ok
		}
	}
	return out
}

func (m *Manager) cleanupRules() {
	m.sets = map[string]*routeSet{}
	m.replies = map[string]int{}
	m.srcRoutes = map[netip.Prefix]string{}
	if m.opt.DryRun {
		return
	}
	m.ipBatch(fmt.Sprintf("route flush proto %d\n", srcRouteProto))
	out, err := m.ip("-j", "rule", "show")
	if err == nil {
		var rules []struct {
			Priority int `json:"priority"`
		}
		var b strings.Builder
		if json.Unmarshal([]byte(out), &rules) == nil {
			for _, r := range rules {
				if r.Priority >= 15000 && r.Priority <= ruleLast {
					fmt.Fprintf(&b, "rule del priority %d\n", r.Priority)
				}
			}
		}
		for i := tableSetBase; i < tableReplyBase+64; i++ {
			fmt.Fprintf(&b, "route flush table %d\n", i)
		}
		m.ipBatch(b.String())
	}
}

// policyAggregate sorts and de-duplicates prefixes for display.
func policyAggregate(in []netip.Prefix) []netip.Prefix {
	seen := map[netip.Prefix]bool{}
	var out []netip.Prefix
	for _, p := range in {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}
