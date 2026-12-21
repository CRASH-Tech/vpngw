package mesh

import (
	"net/netip"
	"slices"
	"time"
)

// PeerStatus is a site's live state.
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
	RxBytes     uint64    // over all its sessions so far
	TxBytes     uint64
	// RTT and Loss of the session used for sending (zero without probes).
	RTT  time.Duration
	Loss float64
}

// LinkStatus is one session with a site.
type LinkStatus struct {
	Direction string // "out": we connected; "in": the site did
	Transport string
	Remote    string
	Endpoint  int // index of the endpoint (outbound links)
	Since     time.Time
	Version   int
	TunnelIP  string // the address the site assigned to us (outbound links)
	RxBytes   uint64
	TxBytes   uint64
	LastRx    time.Time
	Active    bool // used for sending

	Probes   bool   // the site answers probes (version 2)
	State    string // up or degraded (with probes)
	RTT      time.Duration
	SRTT     time.Duration
	Loss     float64
	LastPong time.Time
	MTU      int // negotiated
	PathMTU  int // measured; 0 = not (yet)
}

// EndpointStatus is how dialing one endpoint of a site went.
type EndpointStatus struct {
	Endpoint Endpoint
	Current  bool // the outbound session uses it
	LastTry  time.Time
	LastOK   time.Time
	Error    *Reason // of the last failed attempt, if it failed after the last success
}

// Info describes the node.
type Info struct {
	PublicKey string
	Address   netip.Prefix
	MTU       int
	Listen    []Endpoint
}

// Info returns this node's description.
func (n *Node) Info() Info {
	return Info{PublicKey: n.PublicKey().String(), Address: n.cfg.Address, MTU: n.cfg.MTU, Listen: slices.Clone(n.cfg.Listen)}
}

// Peers returns the live state of every site.
func (n *Node) Peers() []PeerStatus {
	now := time.Now()
	var out []PeerStatus
	for _, p := range n.set.Load().peers {
		out = append(out, p.status(now))
	}
	return out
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

func (p *peer) status(now time.Time) PeerStatus {
	pc := p.conf()
	st := PeerStatus{Name: p.name, InterfaceUp: p.device() != nil, MTU: int(p.mtu.Load()),
		RxBytes: p.rx.Load(), TxBytes: p.tx.Load()}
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
		st.State = StateUp
		if active.probe != nil {
			st.State = active.probe.state(now)
			ps := active.probe.stats(now)
			st.RTT, st.Loss = ps.SRTT, ps.Loss
		}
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
	if l.localIP != 0 {
		ls.TunnelIP = netip.AddrFrom4(ip4(l.localIP)).String()
	}
	if ns := l.lastRx.Load(); ns != 0 {
		ls.LastRx = time.Unix(0, ns)
	}
	if l.probe != nil {
		ps := l.probe.stats(now)
		ls.Probes, ls.State = true, l.probe.state(now)
		ls.RTT, ls.SRTT, ls.Loss, ls.LastPong, ls.PathMTU = ps.RTT, ps.SRTT, ps.Loss, ps.LastPong, ps.PathMTU
	}
	return ls
}
