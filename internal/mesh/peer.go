package mesh

import (
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"vpngw/internal/mesh/keys"
	"vpngw/internal/mesh/noise"
)

// peer is a neighbour: a node this one has a link with (configured), and its
// current sessions: at most one it opened to us (inbound) and one we opened
// to it (outbound). Both may be up when each side dials the other; the
// outbound one is then used for sending.
type peer struct {
	// Fixed for the peer's lifetime: what its sessions are built on.
	name string
	pub  keys.PublicKey
	psk  [32]byte

	cfg atomic.Pointer[PeerConfig] // replaced in place when only the interval changes

	rx, tx atomic.Uint64 // bytes over all its sessions so far (transit included)

	pmtu atomic.Int32 // the last path MTU found (0: none yet); the next link starts with it

	stop     chan struct{} // closed when the peer is removed or the node stops
	stopOnce sync.Once
	onDown   func() // called when one of its sessions closes

	mu         sync.Mutex
	in, out    *link
	eps        []endpointState // per configured endpoint
	lastErr    *Reason         // why the last attempt or link failed
	lastUp     time.Time       // when a link was last established
	downSince  time.Time       // when the last link went away (zero while up)
	reconnects uint64          // established links lost
	created    time.Time
}

type endpointState struct {
	lastTry, lastOK time.Time
	err             *Reason
	logged          time.Time // when its failure was last logged
}

func newPeer(pc *PeerConfig, psk [32]byte) *peer {
	p := &peer{name: pc.Name, pub: pc.PublicKey, psk: psk, stop: make(chan struct{}),
		eps: make([]endpointState, len(pc.Endpoints)), created: time.Now()}
	p.cfg.Store(pc)
	return p
}

func (p *peer) conf() *PeerConfig { return p.cfg.Load() }

// active returns the session to send through, preferring the outbound one.
func (p *peer) active() *link {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.out != nil {
		return p.out
	}
	return p.in
}

// remoteHost is where the neighbour is seen from: the source of its own
// link to us when there is one (its address after any NAT), else the host
// we dialled; no port.
func (p *peer) remoteHost() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, l := range []*link{p.in, p.out} {
		if l != nil && !l.closed() && l.remote != "" {
			if h, _, err := net.SplitHostPort(l.remote); err == nil {
				return h
			}
			return l.remote
		}
	}
	return ""
}

// adopt makes l the peer's session in its direction, closing the one it
// replaces; false if the peer was shut down meanwhile (l is then closed).
func (p *peer) adopt(l *link) bool {
	p.mu.Lock()
	slot := &p.in
	if l.outbound {
		slot = &p.out
	}
	old := *slot
	*slot = l
	p.lastUp, p.downSince = l.since, time.Time{}
	if l.outbound && l.endpoint < len(p.eps) {
		p.eps[l.endpoint].lastOK, p.eps[l.endpoint].err = l.since, nil
	}
	p.mu.Unlock()
	if old != nil {
		old.closeWith(&Reason{Kind: "replaced", Text: "replaced by a new session"})
	}
	if p.stopped() {
		l.closeWith(nil)
		return false
	}
	return true
}

// detach forgets l if it is still one of the peer's sessions.
func (p *peer) detach(l *link, why *Reason) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.in == l {
		p.in = nil
	}
	if p.out == l {
		p.out = nil
	}
	if why != nil && why.Kind != "replaced" {
		p.lastErr = why
		p.reconnects++
	}
	if p.in == nil && p.out == nil && p.downSince.IsZero() {
		p.downSince = time.Now()
	}
}

// attempt records a failed dial of endpoint i; true if it is worth a log
// line (a new reason, or the same one not logged for 10 minutes).
func (p *peer) attempt(i int, why *Reason) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if i >= len(p.eps) {
		return true
	}
	e := &p.eps[i]
	now := time.Now()
	log := e.err == nil || e.err.Kind != why.Kind || now.Sub(e.logged) > 10*time.Minute
	e.lastTry, e.err = now, why
	if log {
		e.logged = now
	}
	if p.in == nil && p.out == nil {
		p.lastErr = why
	}
	return log
}

// shutdown stops the peer for good: its dial loop ends and its sessions close.
func (p *peer) shutdown() {
	p.stopOnce.Do(func() { close(p.stop) })
	p.mu.Lock()
	in, out := p.in, p.out
	p.mu.Unlock()
	for _, l := range []*link{in, out} {
		if l != nil {
			l.closeWith(nil)
		}
	}
}

func (p *peer) stopped() bool {
	select {
	case <-p.stop:
		return true
	default:
		return false
	}
}

// session is what a link needs from a stream Session, a dialed PacketConn or
// an accepted PacketSession.
type session interface {
	WritePacket(pkt []byte) error
	WriteFrame(hdr [noise.FrameHeader]byte, pkt []byte) error
	WriteControl(msg []byte, size int) error
	WriteKeepalive() error
	RunCover(maxInterval time.Duration, maxJunk int, stop <-chan struct{})
	SetMaxPad(n int)
	SetMaxPayload(n int)
}

// outPkt is a packet queued on a link: a plain one for the neighbour itself,
// or a frame for a node behind it (hdr set).
type outPkt struct {
	pkt   []byte
	frame bool
	hdr   [noise.FrameHeader]byte
}

// link is one established session with a neighbour.
type link struct {
	p         *peer
	outbound  bool
	endpoint  int // index of the endpoint dialled (outbound links)
	transport string
	version   int // the neighbour's protocol version
	mtu       int // negotiated in the handshake
	sess      session
	closeFn   func() // releases the transport; may be nil

	// eff is the largest packet the link carries now: mtu, or less when the
	// path MTU search found less.
	eff atomic.Int32

	probe *prober

	queue chan outPkt
	done  chan struct{}
	once  sync.Once
	why   atomic.Pointer[Reason] // why it was closed

	lastSeen atomic.Int64 // unix nanos of the last datagram (accepted udp links)

	remote string    // the neighbour's address
	since  time.Time // when the session was established
	rx, tx atomic.Uint64
	lastRx atomic.Int64 // unix nanos of the last packet from the neighbour
}

func (n *Node) newLink(p *peer, outbound bool, sess session, transport string, ver, mtu int) *link {
	sess.SetMaxPad(n.cfg.MaxPad)
	// Padding never takes a record past the link MTU: frames fit too, as
	// the nodes behind a neighbour get an MTU smaller by the frame header.
	sess.SetMaxPayload(mtu)
	l := &link{
		p:         p,
		outbound:  outbound,
		transport: transport,
		version:   ver,
		mtu:       mtu,
		sess:      sess,
		queue:     make(chan outPkt, 512),
		done:      make(chan struct{}),
		since:     time.Now(),
	}
	l.eff.Store(int32(mtu))
	known := int(p.pmtu.Load())
	if known == 0 && n.cfg.KnownPathMTU != nil {
		known = n.cfg.KnownPathMTU(p.pub)
	}
	l.probe = newProber(l.since, n.cfg.ProbeInterval, mtu, transport == UDP, known)
	return l
}

// startLink runs the link's writer, its cover traffic (which also keeps NAT
// bindings alive) and its prober until it is closed, and starts the
// exchange of records with the neighbour.
func (n *Node) startLink(l *link) {
	go func() {
		for {
			select {
			case <-l.done:
				return
			case o := <-l.queue:
				var err error
				if o.frame {
					err = l.sess.WriteFrame(o.hdr, o.pkt)
				} else {
					err = l.sess.WritePacket(o.pkt)
				}
				if err != nil {
					l.closeWith(&Reason{Kind: "error", Text: "send failed: " + err.Error()})
					return
				}
				size := uint64(len(o.pkt))
				l.tx.Add(size)
				l.p.tx.Add(size)
			}
		}
	}()
	interval := l.p.conf().Interval
	if interval <= 0 {
		interval = n.cfg.Interval
	}
	if n.cfg.Cover {
		go l.sess.RunCover(interval, noise.CoverMaxJunk, l.done)
	} else {
		go plainKeepalive(l.sess, interval, l.done)
	}
	go n.runProber(l)
	n.linkUp(l)
}

// enqueue queues a packet on the link; dropped when the queue is full
// (backpressure: the TUN reader must not stall).
func (l *link) enqueue(o outPkt) {
	select {
	case l.queue <- o:
	default:
	}
}

func (l *link) closeWith(why *Reason) {
	l.once.Do(func() {
		if why != nil {
			l.why.Store(why)
		}
		close(l.done)
		l.p.detach(l, why)
		if l.closeFn != nil {
			l.closeFn()
		}
		if l.p.onDown != nil {
			l.p.onDown()
		}
	})
}

func (l *link) closed() bool {
	select {
	case <-l.done:
		return true
	default:
		return false
	}
}

// plainKeepalive sends a fixed-interval keepalive (used when cover traffic is off).
func plainKeepalive(sess session, interval time.Duration, stop <-chan struct{}) {
	tk := time.NewTicker(interval)
	defer tk.Stop()
	for {
		select {
		case <-stop:
			return
		case <-tk.C:
			if err := sess.WriteKeepalive(); err != nil {
				return
			}
		}
	}
}

// receive handles a record from a neighbour: a packet from it, a frame from
// or for another node, or a control message.
func (n *Node) receive(l *link, kind noise.Kind, data []byte) {
	switch kind {
	case noise.KindIP:
		l.rx.Add(uint64(len(data)))
		l.p.rx.Add(uint64(len(data)))
		l.lastRx.Store(time.Now().UnixNano())
		if r := n.remotes.Load().byKey[l.p.pub]; r != nil {
			n.deliver(r, data)
		}
	case noise.KindFrame:
		l.rx.Add(uint64(len(data)))
		l.p.rx.Add(uint64(len(data)))
		l.lastRx.Store(time.Now().UnixNano())
		n.frame(data)
	case noise.KindControl:
		n.control(l, data)
	}
}

// control answers a probe or records the answer to ours, and handles the
// exchange of records.
func (n *Node) control(l *link, msg []byte) {
	if len(msg) == 0 {
		return
	}
	switch msg[0] {
	case msgPing, msgPong:
		m, ok := decodeProbe(msg)
		if !ok {
			return
		}
		if m.typ == msgPing {
			m.typ = msgPong
			_ = l.sess.WriteControl(m.encode(), 0)
			return
		}
		now := time.Now()
		if m.size != 0 {
			l.probe.pmtuPong(m.seq, int(m.size), now)
		} else {
			l.probe.pong(m.seq, time.Unix(0, m.sent), now)
		}
	case msgRecord:
		n.gotRecord(l, msg[1:])
	case msgSummary:
		n.gotSummary(l, msg[1:])
	case msgRequest:
		n.gotRequest(l, msg[1:])
	case msgRPC:
		n.gotRPC(msg)
	case msgRekey:
		n.gotRekey(l, msg)
	case msgRekeyAck:
		n.gotRekeyAck(msg)
	default:
		// A message of a newer version.
	}
}

// runProber probes the link until it closes: it drops a link that stopped
// answering and shrinks what the link carries when the path carries less.
func (n *Node) runProber(l *link) {
	t := time.NewTimer(jitter(n.cfg.ProbeInterval))
	defer t.Stop()
	for {
		select {
		case <-l.done:
			return
		case <-t.C:
		}
		t.Reset(jitter(n.cfg.ProbeInterval))
		now := time.Now()
		if d := l.probe.silentFor(now); d >= n.cfg.DeadAfter {
			n.cfg.Logf("[%s] no answer to probes for %s: dropping the link to %s", l.p.name, d.Round(time.Second), l.remote)
			l.closeWith(&Reason{Kind: "dead", Text: "stopped answering probes (" + d.Round(time.Second).String() + ")"})
			return
		}
		seq := l.probe.ping(now)
		if err := l.sess.WriteControl(probeMsg{typ: msgPing, seq: seq, sent: now.UnixNano()}.encode(), 0); err != nil {
			l.closeWith(&Reason{Kind: "error", Text: "send failed: " + err.Error()})
			return
		}
		if size, seq, ok := l.probe.pmtuNext(now); ok {
			_ = l.sess.WriteControl(probeMsg{typ: msgPing, seq: seq, sent: now.UnixNano(), size: uint16(size)}.encode(), size)
		}
		if pm := l.probe.pathMTU(); pm != 0 {
			if old := l.p.pmtu.Swap(int32(pm)); int(old) != pm && n.cfg.OnPathMTU != nil {
				n.cfg.OnPathMTU(l.p.pub, l.p.name, pm)
			}
			eff := min(pm, l.mtu)
			if int32(eff) != l.eff.Load() {
				if eff < l.mtu {
					n.cfg.Logf("[%s] the path carries %d-byte packets, less than the MTU %d: lowering the tunnel MTU", l.p.name, eff, l.mtu)
				} else {
					n.cfg.Logf("[%s] the path carries the full MTU %d again", l.p.name, eff)
				}
				l.eff.Store(int32(eff))
				l.sess.SetMaxPayload(eff)
				n.kick()
			}
		}
	}
}

// jitter spreads d by ±25 % so probes do not form a fixed heartbeat.
func jitter(d time.Duration) time.Duration {
	return d*3/4 + time.Duration(rand.Int64N(int64(d)/2+1))
}

func ip4(v uint32) [4]byte { return [4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)} }

func u32(a [4]byte) uint32 {
	return uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])
}
