package mesh

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"vpngw/internal/mesh/keys"
)

// Control message types (first byte). Probes are 1 and 2 (hello.go).
const (
	msgRecord  = 3 // a node record (JSON), flooded
	msgSummary = 4 // (short key, seq) of every record the sender has
	msgRequest = 5 // short keys of records the sender wants
)

// selfRecord is this node's current record.
type selfRecord struct {
	rec Record
	raw []byte
	sig string // what makes a new record worth flooding at once
}

// kick asks the router to recompute (non-blocking; repeated kicks merge).
func (n *Node) kick() {
	select {
	case n.kickc <- struct{}{}:
	default:
	}
}

// linkUp starts the record exchange on a new link and lets the router know.
func (n *Node) linkUp(l *link) {
	n.kick()
	go func() {
		// Our record first, then what we have: the neighbour asks for the rest.
		n.recompute()
		if s := n.self.Load(); s != nil {
			_ = l.sess.WriteControl(append([]byte{msgRecord}, s.raw...), 0)
		}
		n.sendSummary(l)
	}()
}

// router keeps the records and paths current until quit is closed.
func (n *Node) router(quit <-chan struct{}) {
	record := time.NewTicker(n.cfg.RecordEvery)
	summary := time.NewTicker(n.cfg.SummaryEvery)
	defer record.Stop()
	defer summary.Stop()
	for {
		select {
		case <-quit:
			return
		case <-n.kickc:
			n.recompute()
		case <-record.C:
			n.refreshRecord()
			n.recompute()
		case <-summary.C:
			for _, l := range n.links() {
				n.sendSummary(l)
			}
		}
	}
}

// links returns the active sessions of all neighbours.
func (n *Node) links() []*link {
	var out []*link
	for _, p := range n.set.Load().peers {
		p.mu.Lock()
		for _, l := range []*link{p.out, p.in} {
			if l != nil && !l.closed() {
				out = append(out, l)
			}
		}
		p.mu.Unlock()
	}
	return out
}

// ownLinks are this node's links that are up, best session per neighbour.
func (n *Node) ownLinks(now time.Time) ([]edge, []RecordLink) {
	var edges []edge
	var recs []RecordLink
	for _, p := range n.set.Load().peers {
		l := p.active()
		if l == nil || l.closed() {
			continue
		}
		st := l.probe.stats(now)
		state := l.probe.state(now)
		mtu := int(l.eff.Load())
		edges = append(edges, edge{to: p.pub, cost: linkCost(state, st.SRTT.Microseconds(), st.Loss), mtu: mtu})
		recs = append(recs, RecordLink{Key: p.pub.String(), State: state, RTT: st.SRTT.Microseconds(), Loss: st.Loss, MTU: mtu,
			Rx: p.rx.Load(), Tx: p.tx.Load(), Seen: p.remoteHost()})
	}
	sort.Slice(recs, func(i, j int) bool { return recs[i].Key < recs[j].Key })
	return edges, recs
}

// makeRecord builds this node's record; seq orders it.
func (n *Node) makeRecord(now time.Time, links []RecordLink) selfRecord {
	n.expMu.Lock()
	exports := slices.Clone(n.exports)
	acl := slices.Clone(n.acl)
	public := slices.Clone(n.public)
	src := n.sources
	about := n.about
	n.expMu.Unlock()
	r := Record{Key: n.PublicKey().String(), Name: n.cfg.Name, Seq: now.UnixNano(), Addr: n.cfg.Address.Addr().String(), Fixed: n.cfg.AddressFixed, Prev: n.cfg.PrevKey,
		Version: n.cfg.Version, Links: links, ACL: acl, Public: public, Panel: n.cfg.Panel,
		Exports: prefixStrings(exports), Pools: prefixStrings(src.Pools), Transit: prefixStrings(src.Transit), Routed: prefixStrings(src.Routed),
		Country: about.Country, Auto: n.cfg.AutoLinks}
	if bw := about.Bandwidth; bw.Down > 0 || bw.Up > 0 {
		r.BW = []uint64{bw.Down, bw.Up}
	}
	if ses := n.sessions.Load(); ses > 0 {
		r.Stats = &RecordSummary{Sessions: int(ses)}
	}
	// What changes routing elsewhere: which links, exports, ACL, sources.
	// RTT and counters go out with the periodic refresh.
	var sig strings.Builder
	for _, l := range links {
		fmt.Fprintf(&sig, "%s/%s/%d;", l.Key, l.State, l.MTU)
	}
	fmt.Fprintf(&sig, "|%v|%v|%v|%v|%v|%v|%v|%v", r.Exports, r.ACL, r.Public, r.Pools, r.Transit, r.Routed, r.Country, r.BW)
	raw, _ := json.Marshal(r)
	return selfRecord{rec: r, raw: raw, sig: sig.String()}
}

// refreshRecord makes a new record (new seq, current counters) and floods it.
func (n *Node) refreshRecord() {
	_, links := n.ownLinks(time.Now())
	s := n.makeRecord(time.Now(), links)
	n.self.Store(&s)
	n.flood(append([]byte{msgRecord}, s.raw...), nil)
}

// flood sends a message to every neighbour but one (from, the one it came
// from; nil = all).
func (n *Node) flood(msg []byte, from *peer) {
	for _, l := range n.links() {
		if l.p != from {
			_ = l.sess.WriteControl(msg, 0)
		}
	}
}

func (n *Node) sendSummary(l *link) {
	seq := int64(0)
	if s := n.self.Load(); s != nil {
		seq = s.rec.Seq
	}
	_ = l.sess.WriteControl(append([]byte{msgSummary}, n.db.summary(n.PublicKey(), seq)...), 0)
}

// gotRecord stores a record from a neighbour and passes it on if it is new.
func (n *Node) gotRecord(l *link, raw []byte) {
	r, isNew, err := n.db.merge(raw, n.PublicKey(), time.Now())
	if err != nil {
		n.cfg.Logf("[%s] bad record: %v", l.p.name, err)
		return
	}
	if !isNew {
		return
	}
	n.flood(append([]byte{msgRecord}, raw...), l.p)
	if r.Addr == n.cfg.Address.Addr().String() {
		n.cfg.Logf("node %s has this node's overlay address %s: the one with an automatic address moves", r.Name, r.Addr)
	}
	n.kick()
}

// gotSummary answers a neighbour's summary: records it lacks, requests for
// records it has newer.
func (n *Node) gotSummary(l *link, summary []byte) {
	seq := int64(0)
	self := n.self.Load()
	if self != nil {
		seq = self.rec.Seq
	}
	send, request := n.db.compare(summary, n.PublicKey(), seq)
	for _, k := range send {
		if k == n.PublicKey() {
			if self != nil {
				_ = l.sess.WriteControl(append([]byte{msgRecord}, self.raw...), 0)
			}
		} else if e, ok := n.db.get(k); ok {
			_ = l.sess.WriteControl(append([]byte{msgRecord}, e.raw...), 0)
		}
	}
	if len(request) > 0 {
		msg := []byte{msgRequest}
		for _, sk := range request {
			msg = append(msg, sk[:]...)
		}
		_ = l.sess.WriteControl(msg, 0)
	}
}

// gotRequest sends the records a neighbour asked for.
func (n *Node) gotRequest(l *link, req []byte) {
	self := n.self.Load()
	for i := 0; i+8 <= len(req); i += 8 {
		sk := recordKey(req[i : i+8])
		if sk == shortKey(n.PublicKey()) {
			if self != nil {
				_ = l.sess.WriteControl(append([]byte{msgRecord}, self.raw...), 0)
			}
			continue
		}
		if k, ok := n.db.byShort(sk); ok {
			if e, ok := n.db.get(k); ok {
				_ = l.sess.WriteControl(append([]byte{msgRecord}, e.raw...), 0)
			}
		}
	}
}

// recompute brings the own record, the paths and the remotes up to date and
// tells the owner when something that matters for routing changed.
func (n *Node) recompute() {
	n.routeMu.Lock()
	defer n.routeMu.Unlock()
	now := time.Now()
	own, links := n.ownLinks(now)
	s := n.makeRecord(now, links)
	if cur := n.self.Load(); cur == nil || cur.sig != s.sig {
		n.self.Store(&s)
		n.flood(append([]byte{msgRecord}, s.raw...), nil)
	}
	recs := n.db.records()
	routes := shortestPaths(n.PublicKey(), own, recs, n.routes)
	n.routes = routes
	if n.db.expire(now, n.cfg.RecordTTL, func(k keys.PublicKey) bool { _, ok := routes[k]; return ok }) {
		recs = n.db.records()
	}
	n.syncRemotes(recs, routes)
	if sig := n.routingSig(); sig != n.lastSig {
		n.lastSig = sig
		if n.OnChange != nil {
			go n.OnChange()
		}
	}
}

// syncRemotes makes the remotes match the neighbours and the records: TUNs
// for new ones, routes and MTUs for all, gone ones closed. Called with
// routeMu held.
func (n *Node) syncRemotes(recs map[keys.PublicKey]lsEntry, routes map[keys.PublicKey]route) {
	old := n.remotes.Load()
	next := &remoteSet{byKey: map[keys.PublicKey]*remote{}, byAddr: map[uint32]*remote{}}
	peers := n.set.Load()
	usedIf := map[string]bool{}
	want := map[keys.PublicKey]string{} // key → name
	for _, p := range peers.peers {
		want[p.pub] = p.name
	}
	for k, e := range recs {
		if _, ok := want[k]; !ok {
			want[k] = e.rec.Name
		}
	}
	// Keep existing ones (and their interfaces) first.
	for k := range want {
		if r := old.byKey[k]; r != nil {
			next.byKey[k] = r
			usedIf[r.iface] = true
		}
	}
	// Close the gone ones before new ones open: a new key of a node gets
	// the interface name its old key had.
	for k, r := range old.byKey {
		if next.byKey[k] != r {
			r.close()
		}
	}
	keysSorted := make([]keys.PublicKey, 0, len(want))
	for k := range want {
		keysSorted = append(keysSorted, k)
	}
	sort.Slice(keysSorted, func(i, j int) bool { return want[keysSorted[i]] < want[keysSorted[j]] })
	for _, k := range keysSorted {
		if next.byKey[k] != nil {
			continue
		}
		name := want[k]
		iface := n.cfg.IfaceName(name)
		if p := peers.byKey[k]; p != nil && p.conf().Interface != "" {
			iface = p.conf().Interface
		}
		if usedIf[iface] {
			iface = n.cfg.IfaceName(trunc(name, 7) + "-" + hex.EncodeToString(k[:2]))
		}
		usedIf[iface] = true
		r := newRemote(k, name, iface, n.tunIP, n.cfg.Logf)
		if n.running.Load() {
			n.openDevice(r, n.cfg.MTU)
			n.cfg.Logf("[%s] tun %s up: traffic routed into it goes to node %s", name, iface, name)
		}
		next.byKey[k] = r
	}
	for k, r := range next.byKey {
		if e, ok := recs[k]; ok {
			if a, err := netip.ParseAddr(e.rec.Addr); err == nil && a.Is4() {
				r.addr.Store(u32(a.As4()))
			}
			routed := e.rec.sources().Routed
			r.routed.Store(&routed)
		}
		if a := r.addr.Load(); a != 0 {
			next.byAddr[a] = r
		}
		rt, ok := routes[k]
		nh := peers.byKey[rt.next]
		prev := r.rt.Load()
		if !ok || nh == nil {
			if prev != nil {
				n.cfg.Logf("[%s] unreachable", r.name)
			}
			r.rt.Store(nil)
			continue
		}
		if prev == nil || prev.next != nh || prev.hops != rt.hops {
			if rt.hops == 1 {
				n.cfg.Logf("[%s] reached directly", r.name)
			} else {
				n.cfg.Logf("[%s] reached via %s (%d hops)", r.name, nh.name, rt.hops)
			}
		}
		mtu := min(rt.mtu, n.cfg.MTU)
		if rt.hops > 1 {
			mtu -= 10 // the frame header
		}
		r.rt.Store(&routeState{next: nh, hops: rt.hops, cost: rt.cost, mtu: mtu, path: rt.path})
		n.setMTU(r, mtu)
	}
	n.remotes.Store(next)
}

// routingSig summarises what the owner's routing depends on: remotes, their
// interfaces, reachability and exports.
func (n *Node) routingSig() string {
	var b strings.Builder
	set := n.remotes.Load()
	ks := make([]string, 0, len(set.byKey))
	for k, r := range set.byKey {
		e, _ := n.db.get(k)
		ks = append(ks, fmt.Sprintf("%s=%s/%v/%v/%v/%v/%v/%v", r.name, r.iface, r.rt.Load() != nil, e.rec.Exports, e.rec.ACL,
			e.rec.Pools, e.rec.Transit, e.rec.Routed))
	}
	sort.Strings(ks)
	b.WriteString(strings.Join(ks, ";"))
	return b.String()
}

func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// SetSources changes the ranges this node announces (its pools, routed
// hosts and the sources it takes untranslated) and floods the new record.
func (n *Node) SetSources(s Sources) {
	n.expMu.Lock()
	n.sources = cloneSources(s)
	n.expMu.Unlock()
	n.kick()
}

func cloneSources(s Sources) Sources {
	return Sources{Pools: slices.Clone(s.Pools), Transit: slices.Clone(s.Transit), Routed: slices.Clone(s.Routed)}
}

// SetAbout changes what the record tells about this node and floods it.
func (n *Node) SetAbout(a About) {
	n.expMu.Lock()
	n.about = a
	n.expMu.Unlock()
	n.kick()
}

// SetExports changes what this node offers to the mesh and who may use it,
// and floods the new record.
func (n *Node) SetExports(exports []netip.Prefix, acl []string) {
	n.expMu.Lock()
	n.exports, n.acl = slices.Clone(exports), slices.Clone(acl)
	n.expMu.Unlock()
	n.kick()
}
