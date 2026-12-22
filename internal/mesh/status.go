package mesh

import (
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"
)

// PeerStatus is the live state of the link to a neighbour.
type PeerStatus struct {
	Name        string
	State       string // StateUp, StateDegraded, StateDown, StateWaiting
	InterfaceUp bool
	MTU         int // its TUN's MTU now
	Links       []LinkStatus
	Endpoints   []EndpointStatus
	LastError   *Reason   // why the last attempt or link failed (nil if none)
	LastUp      time.Time // when a link was last established
	DownSince   time.Time // since when no link is up (zero while up)
	Reconnects  uint64    // established links lost
	RxBytes     uint64    // over all its sessions so far (transit included)
	TxBytes     uint64
	// RTT and Loss of the session used for sending.
	RTT  time.Duration
	Loss float64
}

// LinkStatus is one session with a neighbour.
type LinkStatus struct {
	Direction string // "out": we connected; "in": the neighbour did
	Transport string
	Remote    string
	Endpoint  int // index of the endpoint (outbound links)
	Since     time.Time
	Version   int
	RxBytes   uint64
	TxBytes   uint64
	LastRx    time.Time
	Active    bool // used for sending

	Probes   bool   // always true since protocol 2
	State    string // up or degraded
	RTT      time.Duration
	SRTT     time.Duration
	Loss     float64
	LastPong time.Time
	MTU      int // negotiated
	PathMTU  int // measured; 0 = not (yet)
}

// EndpointStatus is how dialing one endpoint of a neighbour went.
type EndpointStatus struct {
	Endpoint Endpoint
	Current  bool // the outbound session uses it
	LastTry  time.Time
	LastOK   time.Time
	Error    *Reason // of the last failed attempt, if it failed after the last success
}

// NodeStatus is a node of the mesh as this one knows it.
type NodeStatus struct {
	Name      string
	Key       string
	Addr      netip.Addr // overlay address (invalid until its record arrived)
	AddrFixed bool       // set by hand there (it does not move on a clash)
	Iface     string     // its TUN here ("" for this node)
	Version   string
	Self      bool // this node
	Neighbor  bool // configured link
	Reachable bool
	Hops      int
	Cost      int
	Via       string // the neighbour traffic to it goes through
	MTU       int    // its TUN's MTU
	Exports   []netip.Prefix
	Sources   Sources // its pools, routed hosts and the sources it takes untranslated
	Exit      bool    // exports 0.0.0.0/0
	ACL       []string
	AllowsUs  bool // its ACL admits this node
	Links     []NodeLink
	Public    []string
	Panel     string    // its admin panel, as its record tells
	About     About     // its country and uplink, as its record tells
	Updated   time.Time // when its current record arrived
	RxBytes   uint64    // end to end, this node with it
	TxBytes   uint64
	Sessions  int      // its VPN sessions (from its record)
	Path      []string // names of the nodes traffic to it crosses, it last (empty for this node)
	AutoLinks bool     // it links with every node of the mesh by itself (its record's al)
}

// NodeLink is a link of a node, as its record tells.
type NodeLink struct {
	Name  string // the other end ("" if unknown)
	Key   string
	State string
	RTT   time.Duration
	Loss  float64
	MTU   int
	Rx    uint64
	Tx    uint64
	Seen  string // where the other end is seen from (host)
}

// Info describes the node.
type Info struct {
	Name      string
	PublicKey string
	Address   netip.Prefix
	MTU       int
	Listen    []Endpoint
	// ListenFailed: listeners that could not be opened (Config.ListenSoft),
	// with the error; Listen holds the others.
	ListenFailed []string
	Exports      []netip.Prefix
	ACL          []string
	Transit      uint64 // bytes passed on for other nodes
	Dropped      uint64 // frames without a way on
}

// Info returns this node's description.
func (n *Node) Info() Info {
	n.expMu.Lock()
	exports, acl := slices.Clone(n.exports), slices.Clone(n.acl)
	var listen []Endpoint
	var failed []string
	for _, ep := range n.cfg.Listen {
		if why, bad := n.listenFailed[ep]; bad {
			failed = append(failed, why)
		} else {
			listen = append(listen, ep)
		}
	}
	n.expMu.Unlock()
	return Info{Name: n.cfg.Name, PublicKey: n.PublicKey().String(), Address: n.cfg.Address, MTU: n.cfg.MTU,
		Listen: listen, ListenFailed: failed, Exports: exports, ACL: acl, Transit: n.transit.Load(), Dropped: n.dropped.Load()}
}

// Peers returns the live state of every neighbour.
func (n *Node) Peers() []PeerStatus {
	now := time.Now()
	remotes := n.remotes.Load()
	var out []PeerStatus
	for _, p := range n.set.Load().peers {
		out = append(out, p.status(now, remotes.byKey[p.pub]))
	}
	return out
}

// Nodes returns every node of the mesh known here, this one first.
func (n *Node) Nodes() []NodeStatus {
	now := time.Now()
	recs := n.db.records()
	remotes := n.remotes.Load()
	peers := n.set.Load()
	names := map[string]string{n.PublicKey().String(): n.cfg.Name}
	for k, e := range recs {
		names[k.String()] = e.rec.Name
	}
	for _, p := range peers.peers {
		if _, ok := names[p.pub.String()]; !ok {
			names[p.pub.String()] = p.name
		}
	}
	linksOf := func(ls []RecordLink) []NodeLink {
		var out []NodeLink
		for _, l := range ls {
			out = append(out, NodeLink{Name: names[l.Key], Key: l.Key, State: l.State, RTT: time.Duration(l.RTT) * time.Microsecond,
				Loss: l.Loss, MTU: l.MTU, Rx: l.Rx, Tx: l.Tx, Seen: l.Seen})
		}
		return out
	}
	info := n.Info()
	_, ownLinks := n.ownLinks(now)
	self := NodeStatus{Name: n.cfg.Name, Key: info.PublicKey, Addr: n.cfg.Address.Addr(), AddrFixed: n.cfg.AddressFixed, Version: n.cfg.Version, Self: true,
		Reachable: true, Exports: info.Exports, ACL: info.ACL, AllowsUs: true, Links: linksOf(ownLinks), Sessions: int(n.sessions.Load()),
		Panel: n.cfg.Panel, AutoLinks: n.cfg.AutoLinks}
	n.expMu.Lock()
	self.Public = slices.Clone(n.public)
	self.Sources = cloneSources(n.sources)
	self.About = n.about
	n.expMu.Unlock()
	self.Exit = hasDefault(self.Exports)
	out := []NodeStatus{self}

	var rest []NodeStatus
	for k, r := range remotes.byKey {
		ns := NodeStatus{Name: r.name, Key: k.String(), Iface: r.iface, Neighbor: peers.byKey[k] != nil, MTU: int(r.mtu.Load()),
			RxBytes: r.rx.Load(), TxBytes: r.tx.Load(), AllowsUs: true}
		if a := r.addr.Load(); a != 0 {
			ns.Addr = netip.AddrFrom4(ip4(a))
		}
		if rs := r.rt.Load(); rs != nil {
			ns.Reachable, ns.Hops, ns.Cost, ns.Via = true, rs.hops, rs.cost, rs.next.name
			for _, k := range strings.Split(rs.path, ",") {
				if name := names[k]; name != "" {
					ns.Path = append(ns.Path, name)
				} else {
					ns.Path = append(ns.Path, k)
				}
			}
		}
		if e, ok := recs[k]; ok {
			ns.Name, ns.Version, ns.Exports, ns.ACL, ns.Public = e.rec.Name, e.rec.Version, e.rec.exports(), e.rec.ACL, e.rec.Public
			ns.Panel, ns.AddrFixed = e.rec.Panel, e.rec.Fixed
			ns.Sources = e.rec.sources()
			ns.About = e.rec.about()
			ns.Links, ns.Updated = linksOf(e.rec.Links), e.received
			ns.AllowsUs = e.rec.allows(n.cfg.Name, n.PublicKey())
			ns.AutoLinks = e.rec.Auto
			ns.Exit = hasDefault(ns.Exports)
			if e.rec.Stats != nil {
				ns.Sessions = e.rec.Stats.Sessions
			}
		}
		rest = append(rest, ns)
	}
	sort.Slice(rest, func(i, j int) bool { return rest[i].Name < rest[j].Name })
	return append(out, rest...)
}

func hasDefault(ps []netip.Prefix) bool {
	for _, p := range ps {
		if p.Bits() == 0 {
			return true
		}
	}
	return false
}

// Rejects returns the refused connection attempts, most recent first.
func (n *Node) Rejects() []Reject {
	n.rejects.mu.Lock()
	out := slices.Clone(n.rejects.entries)
	n.rejects.mu.Unlock()
	slices.SortFunc(out, func(a, b Reject) int { return b.Last.Compare(a.Last) })
	return out
}

// RefusedTotals counts refused connection attempts by kind since the node started.
func (n *Node) RefusedTotals() map[string]uint64 {
	n.rejects.mu.Lock()
	defer n.rejects.mu.Unlock()
	out := map[string]uint64{}
	for k, v := range n.rejects.totals {
		out[k] = v
	}
	return out
}

func (p *peer) status(now time.Time, r *remote) PeerStatus {
	pc := p.conf()
	st := PeerStatus{Name: p.name, RxBytes: p.rx.Load(), TxBytes: p.tx.Load()}
	if r != nil {
		st.InterfaceUp, st.MTU = r.device() != nil, int(r.mtu.Load())
	}
	p.mu.Lock()
	in, out := p.in, p.out
	st.LastError, st.LastUp, st.DownSince, st.Reconnects = p.lastErr, p.lastUp, p.downSince, p.reconnects
	for i, e := range pc.Endpoints {
		es := EndpointStatus{Endpoint: e}
		if i < len(p.eps) {
			s := p.eps[i]
			es.LastTry, es.LastOK = s.lastTry, s.lastOK
			if s.err != nil && !s.lastTry.Before(s.lastOK) {
				es.Error = s.err
			}
		}
		es.Current = out != nil && out.endpoint == i
		st.Endpoints = append(st.Endpoints, es)
	}
	created := p.created
	p.mu.Unlock()

	active := out
	if active == nil {
		active = in
	}
	for _, l := range []*link{out, in} {
		if l == nil || l.closed() {
			continue
		}
		ls := l.status(now)
		ls.Active = l == active
		st.Links = append(st.Links, ls)
	}
	switch {
	case active != nil && !active.closed():
		st.State = active.probe.state(now)
		ps := active.probe.stats(now)
		st.RTT, st.Loss = ps.SRTT, ps.Loss
		st.LastError, st.DownSince = nil, time.Time{}
	case len(pc.Endpoints) == 0:
		st.State = StateWaiting
	default:
		st.State = StateDown
	}
	if st.State != StateUp && st.State != StateDegraded && st.DownSince.IsZero() {
		st.DownSince = created
	}
	return st
}

func (l *link) status(now time.Time) LinkStatus {
	ls := LinkStatus{Direction: "in", Transport: l.transport, Remote: l.remote, Endpoint: l.endpoint, Since: l.since,
		Version: l.version, RxBytes: l.rx.Load(), TxBytes: l.tx.Load(), MTU: l.mtu}
	if l.outbound {
		ls.Direction = "out"
	}
	if ns := l.lastRx.Load(); ns != 0 {
		ls.LastRx = time.Unix(0, ns)
	}
	ps := l.probe.stats(now)
	ls.Probes, ls.State = true, l.probe.state(now)
	ls.RTT, ls.SRTT, ls.Loss, ls.LastPong, ls.PathMTU = ps.RTT, ps.SRTT, ps.Loss, ps.LastPong, ps.PathMTU
	return ls
}
