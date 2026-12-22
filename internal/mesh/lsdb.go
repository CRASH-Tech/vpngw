package mesh

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"vpngw/internal/mesh/keys"
)

// Record is what a node tells the mesh about itself. Every node floods its
// own record over all its links, with a new Seq on every change and at least
// every RecordEvery; the others pass it on unchanged. The mesh is one trust
// domain: only configured keys form links, and records are not signed.
type Record struct {
	Key     string       `json:"k"`             // public key of the node
	Name    string       `json:"n"`             // NODE_NAME
	Seq     int64        `json:"s"`             // origin's clock (ns) when made: newer wins
	Addr    string       `json:"a"`             // overlay address
	Fixed   bool         `json:"af,omitempty"`  // the address was set by hand: it never moves
	Prev    string       `json:"pk,omitempty"`  // the node's previous key: its record is gone
	Version string       `json:"v,omitempty"`   // application version
	Links   []RecordLink `json:"l,omitempty"`   // links that are up
	Exports []string     `json:"e,omitempty"`   // networks it offers; 0.0.0.0/0 = internet exit
	ACL     []string     `json:"acl,omitempty"` // nodes (names or keys) that may use them; empty = all
	Public  []string     `json:"ep,omitempty"`  // how other nodes reach it (endpoints)
	Pools   []string     `json:"p,omitempty"`   // its VPN client ranges in use
	Transit []string     `json:"ts,omitempty"`  // hosts routed through it
	Routed  []string     `json:"rs,omitempty"`  // sources it takes untranslated (ROUTED_SOURCES)
	Panel   string       `json:"w,omitempty"`   // its admin panel (https://host:port), for the operator
	Country string       `json:"cc,omitempty"`  // its country, set by hand (NODE_COUNTRY)
	BW      []uint64     `json:"bw,omitempty"`  // its uplink: down, up in bit/s (TUNNEL_BANDWIDTH)
	// Auto: the node links with every node of the mesh by itself (see
	// AutoPSK); nodes without it (older ones, TUNNEL_AUTO_LINKS off) are
	// linked only as configured.
	Auto  bool           `json:"al,omitempty"`
	Stats *RecordSummary `json:"x,omitempty"`
}

// RecordLink is one link of a node.
type RecordLink struct {
	Key   string  `json:"k"`             // the neighbour's public key
	State string  `json:"st"`            // up or degraded
	RTT   int64   `json:"rtt,omitempty"` // smoothed, µs
	Loss  float64 `json:"loss,omitempty"`
	MTU   int     `json:"mtu,omitempty"` // largest packet the link carries
	Rx    uint64  `json:"rx,omitempty"`  // bytes from the neighbour so far
	Tx    uint64  `json:"tx,omitempty"`
	Seen  string  `json:"ra,omitempty"` // where the neighbour is seen from (host, no port)
}

// RecordSummary is extra state of a node for the operator.
type RecordSummary struct {
	Sessions int `json:"ses,omitempty"` // VPN sessions
}

func (r *Record) pub() (keys.PublicKey, error) { return keys.ParsePublicKey(r.Key) }

// about is what the record tells about the node.
func (r *Record) about() About {
	a := About{Country: r.Country}
	if len(r.BW) == 2 {
		a.Bandwidth = Bandwidth{Down: r.BW[0], Up: r.BW[1]}
	}
	return a
}

// exports parses the exports (invalid ones are skipped).
func (r *Record) exports() []netip.Prefix { return parsePrefixes(r.Exports) }

// sources parses the ranges the node announces.
func (r *Record) sources() Sources {
	return Sources{Pools: parsePrefixes(r.Pools), Transit: parsePrefixes(r.Transit), Routed: parsePrefixes(r.Routed)}
}

// parsePrefixes parses IPv4 networks; invalid ones are skipped.
func parsePrefixes(ss []string) []netip.Prefix {
	var out []netip.Prefix
	for _, e := range ss {
		if p, err := netip.ParsePrefix(e); err == nil && p.Addr().Is4() {
			out = append(out, p.Masked())
		}
	}
	return out
}

func prefixStrings(ps []netip.Prefix) []string {
	var out []string
	for _, p := range ps {
		out = append(out, p.String())
	}
	return out
}

// allows reports whether the node's ACL admits a node.
func (r *Record) allows(name string, key keys.PublicKey) bool {
	if len(r.ACL) == 0 {
		return true
	}
	for _, a := range r.ACL {
		if a == "*" || strings.EqualFold(a, name) || a == key.String() {
			return true
		}
	}
	return false
}

func (r *Record) validate() error {
	if _, err := r.pub(); err != nil {
		return errors.New("record: bad key")
	}
	if a, err := netip.ParseAddr(r.Addr); err != nil || !a.Is4() {
		return errors.New("record: bad address")
	}
	if !ValidPeerName(r.Name) {
		return errors.New("record: bad name")
	}
	return nil
}

// recordKey is the short form of a key in summaries and requests.
type recordKey [8]byte

func shortKey(k keys.PublicKey) recordKey { return recordKey(k[:8]) }

type lsEntry struct {
	rec      Record
	raw      []byte    // as received, passed on as it is
	received time.Time // when this Seq arrived
}

// lsdb holds the records of all known nodes (not our own).
type lsdb struct {
	mu    sync.Mutex
	byKey map[keys.PublicKey]*lsEntry
	// retired: keys a node had before its current one (Record.Prev), with
	// when that was learnt; their records are dropped and not taken again.
	retired map[keys.PublicKey]time.Time
}

func newLSDB() *lsdb { return &lsdb{byKey: map[keys.PublicKey]*lsEntry{}} }

// merge stores a record if it is newer than the one known; true if it was
// (the caller passes it on).
func (d *lsdb) merge(raw []byte, self keys.PublicKey, now time.Time) (*Record, bool, error) {
	var r Record
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, false, err
	}
	if err := r.validate(); err != nil {
		return nil, false, err
	}
	k, _ := r.pub()
	if k == self {
		return nil, false, nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, gone := d.retired[k]; gone {
		return nil, false, nil
	}
	if e := d.byKey[k]; e != nil && e.rec.Seq >= r.Seq {
		return nil, false, nil
	}
	d.byKey[k] = &lsEntry{rec: r, raw: append([]byte(nil), raw...), received: now}
	if prev, err := keys.ParsePublicKey(r.Prev); err == nil && prev != k && prev != self {
		if d.retired == nil {
			d.retired = map[keys.PublicKey]time.Time{}
		}
		d.retired[prev] = now // as retire, under the lock held
		delete(d.byKey, prev)
	}
	return &r, true, nil
}

// retire drops the record of a key a node no longer has and keeps it from
// being taken again (until expire forgets it).
func (d *lsdb) retire(k keys.PublicKey, now time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.retired == nil {
		d.retired = map[keys.PublicKey]time.Time{}
	}
	d.retired[k] = now
	delete(d.byKey, k)
}

// expire drops records not renewed for ttl whose node keep is false for
// (unreachable ones); true if something was dropped.
func (d *lsdb) expire(now time.Time, ttl time.Duration, keep func(keys.PublicKey) bool) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	dropped := false
	for k, at := range d.retired {
		if now.Sub(at) > ttl {
			delete(d.retired, k)
		}
	}
	for k, e := range d.byKey {
		if now.Sub(e.received) > ttl && !keep(k) {
			delete(d.byKey, k)
			dropped = true
		}
	}
	return dropped
}

func (d *lsdb) records() map[keys.PublicKey]lsEntry {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make(map[keys.PublicKey]lsEntry, len(d.byKey))
	for k, e := range d.byKey {
		out[k] = *e
	}
	return out
}

func (d *lsdb) get(k keys.PublicKey) (lsEntry, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if e := d.byKey[k]; e != nil {
		return *e, true
	}
	return lsEntry{}, false
}

// summary lists (short key, seq) of every record, own included.
func (d *lsdb) summary(self keys.PublicKey, selfSeq int64) []byte {
	d.mu.Lock()
	defer d.mu.Unlock()
	b := make([]byte, 0, 16*(len(d.byKey)+1))
	add := func(k keys.PublicKey, seq int64) {
		sk := shortKey(k)
		b = append(b, sk[:]...)
		b = binary.BigEndian.AppendUint64(b, uint64(seq))
	}
	add(self, selfSeq)
	for k, e := range d.byKey {
		add(k, e.rec.Seq)
	}
	return b
}

// compare reads a neighbour's summary: which records it lacks or has older
// (to send), and which it has newer (to request).
func (d *lsdb) compare(summary []byte, self keys.PublicKey, selfSeq int64) (send []keys.PublicKey, request []recordKey) {
	theirs := map[recordKey]int64{}
	for i := 0; i+16 <= len(summary); i += 16 {
		theirs[recordKey(summary[i:i+8])] = int64(binary.BigEndian.Uint64(summary[i+8 : i+16]))
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	ours := map[recordKey]bool{}
	check := func(k keys.PublicKey, seq int64) {
		sk := shortKey(k)
		ours[sk] = true
		if s, ok := theirs[sk]; !ok || s < seq {
			send = append(send, k)
		}
	}
	check(self, selfSeq)
	for k, e := range d.byKey {
		check(k, e.rec.Seq)
	}
	for sk, seq := range theirs {
		if !ours[sk] {
			request = append(request, sk)
			continue
		}
		for k, e := range d.byKey {
			if shortKey(k) == sk && e.rec.Seq < seq {
				request = append(request, sk)
			}
		}
	}
	return send, request
}

// byShort finds a known key by its short form.
func (d *lsdb) byShort(sk recordKey) (keys.PublicKey, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for k := range d.byKey {
		if shortKey(k) == sk {
			return k, true
		}
	}
	return keys.PublicKey{}, false
}

// edge is a usable link of the graph.
type edge struct {
	to   keys.PublicKey
	cost int
	mtu  int
}

// route is how to reach a node.
type route struct {
	next keys.PublicKey // the neighbour to send to
	cost int
	hops int
	mtu  int    // smallest link MTU on the path
	path string // the nodes on the way, the destination last: keys joined by ','
}

// linkCost is the cost of a link: a base per hop, its round-trip time in ms
// and its loss; degraded links cost more. Coarse steps keep paths from
// flapping on jitter.
func linkCost(state string, rttMicros int64, loss float64) int {
	c := 10 + int(rttMicros/1000) + int(loss*200)
	if state == StateDegraded {
		c += 50
	}
	return c
}

// shortestPaths computes routes from self over the links of self (own) and
// the records. A link counts if both ends announce it, except self's own
// links, which count as soon as they are up (a neighbour is reachable before
// its record arrives). prev keeps current next hops unless a path at least
// 20 % cheaper appears.
func shortestPaths(self keys.PublicKey, own []edge, recs map[keys.PublicKey]lsEntry, prev map[keys.PublicKey]route) map[keys.PublicKey]route {
	announces := func(from, to keys.PublicKey) bool {
		e, ok := recs[from]
		if !ok {
			return false
		}
		ts := to.String()
		for _, l := range e.rec.Links {
			if l.Key == ts {
				return true
			}
		}
		return false
	}
	edges := func(u keys.PublicKey) []edge {
		if u == self {
			return own
		}
		e, ok := recs[u]
		if !ok {
			return nil
		}
		var out []edge
		for _, l := range e.rec.Links {
			v, err := keys.ParsePublicKey(l.Key)
			if err != nil {
				continue
			}
			if v != self && !announces(v, u) {
				continue // one-sided
			}
			if v == self && !slices.ContainsFunc(own, func(o edge) bool { return o.to == u }) {
				continue // we do not have that link (any more)
			}
			out = append(out, edge{to: v, cost: linkCost(l.State, l.RTT, l.Loss), mtu: l.MTU})
		}
		return out
	}
	type item struct {
		k keys.PublicKey
		r route
	}
	best := map[keys.PublicKey]route{}
	done := map[keys.PublicKey]bool{}
	queue := []item{}
	for _, e := range own {
		r := route{next: e.to, cost: e.cost, hops: 1, mtu: e.mtu, path: e.to.String()}
		if c, ok := best[e.to]; !ok || better(r, c) {
			best[e.to] = r
			queue = append(queue, item{e.to, r})
		}
	}
	for len(queue) > 0 {
		sort.Slice(queue, func(i, j int) bool { return better(queue[i].r, queue[j].r) })
		it := queue[0]
		queue = queue[1:]
		if done[it.k] || best[it.k] != it.r {
			continue
		}
		done[it.k] = true
		for _, e := range edges(it.k) {
			if e.to == self || done[e.to] {
				continue
			}
			r := route{next: it.r.next, cost: it.r.cost + e.cost, hops: it.r.hops + 1, mtu: minMTU(it.r.mtu, e.mtu), path: it.r.path + "," + e.to.String()}
			if c, ok := best[e.to]; !ok || better(r, c) {
				best[e.to] = r
				queue = append(queue, item{e.to, r})
			}
		}
	}
	// Hysteresis: stay on the previous next hop while it is not much worse.
	for k, r := range best {
		p, ok := prev[k]
		if !ok || p.next == r.next {
			continue
		}
		if alt, ok := pathVia(p.next, k, self, own, edges); ok && alt.cost*4 <= r.cost*5 {
			best[k] = alt
		}
	}
	return best
}

// better orders routes: cheaper, then fewer hops, then by next hop key.
func better(a, b route) bool {
	if a.cost != b.cost {
		return a.cost < b.cost
	}
	if a.hops != b.hops {
		return a.hops < b.hops
	}
	return bytes.Compare(a.next[:], b.next[:]) < 0
}

// pathVia is the cheapest route to dst whose first hop is via.
func pathVia(via, dst, self keys.PublicKey, own []edge, edges func(keys.PublicKey) []edge) (route, bool) {
	var first *edge
	for i := range own {
		if own[i].to == via {
			first = &own[i]
		}
	}
	if first == nil {
		return route{}, false
	}
	if via == dst {
		return route{next: via, cost: first.cost, hops: 1, mtu: first.mtu, path: via.String()}, true
	}
	// Dijkstra from via, not going back through self.
	dist := map[keys.PublicKey]route{via: {next: via, cost: first.cost, hops: 1, mtu: first.mtu, path: via.String()}}
	done := map[keys.PublicKey]bool{self: true}
	for {
		var cur keys.PublicKey
		var cr route
		found := false
		for k, r := range dist {
			if !done[k] && (!found || better(r, cr)) {
				cur, cr, found = k, r, true
			}
		}
		if !found {
			return route{}, false
		}
		if cur == dst {
			return cr, true
		}
		done[cur] = true
		for _, e := range edges(cur) {
			if done[e.to] {
				continue
			}
			r := route{next: via, cost: cr.cost + e.cost, hops: cr.hops + 1, mtu: minMTU(cr.mtu, e.mtu), path: cr.path + "," + e.to.String()}
			if c, ok := dist[e.to]; !ok || better(r, c) {
				dist[e.to] = r
			}
		}
	}
}

func minMTU(a, b int) int {
	switch {
	case a == 0:
		return b
	case b == 0:
		return a
	}
	return min(a, b)
}
