package mesh

import (
	"errors"
	"math/rand/v2"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"vpngw/internal/mesh/ipx"
	"vpngw/internal/mesh/keys"
	"vpngw/internal/mesh/nat"
	"vpngw/internal/mesh/noise"
)

// peer is a site and its current sessions: at most one it opened to us
// (inbound) and one we opened to it (outbound). Both may be up when each side
// dials the other; the outbound one is then used for sending.
type peer struct {
	// Fixed for the peer's lifetime: what its sessions are built on.
	name string
	pub  keys.PublicKey
	psk  [32]byte

	// Replaced in place when only settings sessions do not depend on change.
	cfg  atomic.Pointer[PeerConfig]
	natp atomic.Pointer[nat.Table] // source NAT of clients' traffic to the site; nil = off

	dev atomic.Pointer[devRef] // its TUN while open
	mtu atomic.Int32           // the TUN's MTU now

	rx, tx atomic.Uint64 // bytes over all its sessions so far

	stop     chan struct{} // closed when the peer is removed or the node stops
	stopOnce sync.Once

	mu         sync.Mutex
	in, out    *link
	eps        []endpointState // per configured endpoint
	lastErr    *Reason         // why the last attempt or link failed
	lastUp     time.Time       // when a link was last established
	downSince  time.Time       // when the last link went away (zero while up)
	reconnects uint64          // established links lost
	created    time.Time
}

type devRef struct{ d Device }

type endpointState struct {
	lastTry, lastOK time.Time
	err             *Reason
	logged          time.Time // when its failure was last logged
}

func newPeer(pc *PeerConfig, tunIP [4]byte, logf func(string, ...any)) *peer {
	p := &peer{name: pc.Name, pub: pc.PublicKey, psk: pc.PSK, stop: make(chan struct{}),
		eps: make([]endpointState, len(pc.Endpoints)), created: time.Now()}
	p.update(pc, tunIP, logf)
	return p
}

func (p *peer) conf() *PeerConfig { return p.cfg.Load() }

func (p *peer) natTable() *nat.Table { return p.natp.Load() }

// update applies a configuration that differs from the current one at most in
// settings sessions do not depend on. A NAT table is kept while NAT stays on.
func (p *peer) update(pc *PeerConfig, tunIP [4]byte, logf func(string, ...any)) {
	switch {
	case !pc.NAT:
		p.natp.Store(nil)
	case p.natp.Load() == nil:
		t := nat.New(tunIP)
		name := pc.Name
		t.Warn = func(msg string) { logf("[%s] warning: %s", name, msg) }
		p.natp.Store(t)
	}
	p.cfg.Store(pc)
}

func (p *peer) device() Device {
	if r := p.dev.Load(); r != nil {
		return r.d
	}
	return nil
}

// active returns the session to send through, preferring the outbound one.
func (p *peer) active() *link {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.out != nil {
		return p.out
	}
	return p.in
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

// shutdown stops the peer for good: its dial loop ends, its sessions close
// and its TUN is removed.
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
	if r := p.dev.Swap(nil); r != nil {
		r.d.Close()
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

// send queues a packet read from the site's TUN. Packets are dropped while no
// session is up.
func (p *peer) send(pkt []byte, tunIP [4]byte) {
	l := p.active()
	if l == nil {
		return
	}
	// Clients' traffic first takes the node address (NAT), which is then
	// translated to the address the site assigned to us, like the node's own.
	if nt := p.natTable(); nt != nil && !nt.Out(pkt) {
		return
	}
	if l.localIP != 0 {
		ipx.RewriteSrc4(pkt, tunIP, ip4(l.localIP))
	}
	ipx.ClampMSS(pkt, uint16(l.mss.Load()))
	select {
	case l.queue <- pkt:
	default:
		// Backpressure: drop rather than stall the TUN reader.
	}
}

// session is what a link needs from a stream Session, a dialed PacketConn or
// an accepted PacketSession.
type session interface {
	WritePacket(pkt []byte) error
	WriteControl(msg []byte, size int) error
	WriteKeepalive() error
	RunCover(maxInterval time.Duration, maxJunk int, stop <-chan struct{})
	SetMaxPad(n int)
	SetMaxPayload(n int)
}

// link is one established session with a site.
type link struct {
	p         *peer
	outbound  bool
	endpoint  int // index of the endpoint dialled (outbound links)
	transport string
	version   int // the site's protocol version
	mtu       int // negotiated in the handshake
	sess      session
	closeFn   func() // releases the transport; may be nil

	// localIP is the tunnel address the site assigned to us (outbound links;
	// 0 = none): our node address is translated to it and back.
	localIP uint32

	// mss caps the MSS of TCP handshakes through the link so segments fit.
	mss atomic.Uint32

	probe *prober // nil: the site has no control messages (version 1)

	queue chan []byte
	done  chan struct{}
	once  sync.Once
	why   atomic.Pointer[Reason] // why it was closed

	lastSeen atomic.Int64 // unix nanos of the last datagram (accepted udp links)

	remote string    // the site's address
	since  time.Time // when the session was established
	rx, tx atomic.Uint64
	lastRx atomic.Int64 // unix nanos of the last packet from the site
}

func (n *Node) newLink(p *peer, outbound bool, sess session, transport string, ver, mtu int) *link {
	sess.SetMaxPad(n.cfg.MaxPad)
	sess.SetMaxPayload(mtu)
	l := &link{
		p:         p,
		outbound:  outbound,
		transport: transport,
		version:   ver,
		mtu:       mtu,
		sess:      sess,
		queue:     make(chan []byte, 512),
		done:      make(chan struct{}),
		since:     time.Now(),
	}
	l.mss.Store(uint32(mtu - 40))
	if ver >= 2 {
		l.probe = newProber(l.since, n.cfg.ProbeInterval, mtu, transport == UDP)
	}
	return l
}

// startLink runs the link's writer, its cover traffic (which also keeps NAT
// bindings alive) and its prober until it is closed, and sizes the site's
// TUN for it.
func (n *Node) startLink(l *link) {
	go func() {
		for {
			select {
			case <-l.done:
				return
			case pkt := <-l.queue:
				if err := l.sess.WritePacket(pkt); err != nil {
					l.closeWith(&Reason{Kind: "error", Text: "send failed: " + err.Error()})
					return
				}
				l.tx.Add(uint64(len(pkt)))
				l.p.tx.Add(uint64(len(pkt)))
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
	if l.probe != nil {
		go n.runProber(l)
	}
	n.sizeDevice(l.p, l.mtu)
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

// receive handles a record from the site: an IP packet goes to its TUN, a
// control message is answered or recorded.
func (n *Node) receive(l *link, kind noise.Kind, data []byte) {
	switch kind {
	case noise.KindIP:
		n.deliver(l, data)
	case noise.KindControl:
		n.control(l, data)
	}
}

// deliver writes a packet from the site to its TUN. Which sources a site may
// use and what it may reach is up to the host's firewall (per interface).
func (n *Node) deliver(l *link, pkt []byte) {
	if ipx.Version(pkt) != 4 || len(pkt) < 20 {
		return
	}
	l.rx.Add(uint64(len(pkt)))
	l.p.rx.Add(uint64(len(pkt)))
	l.lastRx.Store(time.Now().UnixNano())
	if l.localIP != 0 {
		ipx.RewriteDst4(pkt, ip4(l.localIP), n.tunIP)
	}
	if nt := l.p.natTable(); nt != nil {
		nt.In(pkt)
	}
	dev := l.p.device()
	if dev == nil {
		return // the interface could not be created (logged)
	}
	ipx.ClampMSS(pkt, uint16(l.mss.Load()))
	if n.flows != nil {
		n.flows.Seen(pkt, "from "+l.p.name)
	}
	if _, err := dev.Write(pkt); err != nil && !errors.Is(err, os.ErrClosed) {
		n.cfg.Logf("[%s] tun write: %v", l.p.name, err)
	}
}

// control answers a probe or records the answer to ours.
func (n *Node) control(l *link, msg []byte) {
	m, ok := decodeProbe(msg)
	if !ok {
		return // a message of a newer version
	}
	switch m.typ {
	case msgPing:
		m.typ = msgPong
		_ = l.sess.WriteControl(m.encode(), 0)
	case msgPong:
		if l.probe == nil {
			return
		}
		now := time.Now()
		if m.size != 0 {
			l.probe.pmtuPong(m.seq, int(m.size), now)
		} else {
			l.probe.pong(m.seq, time.Unix(0, m.sent), now)
		}
	}
}

// runProber probes the link until it closes: it drops a link that stopped
// answering and lowers the TUN's MTU when the path carries less.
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
			mtu := min(pm, l.mtu)
			if uint32(mtu-40) != l.mss.Load() {
				if mtu < l.mtu {
					n.cfg.Logf("[%s] the path carries %d-byte packets, less than the MTU %d: lowering the tunnel MTU", l.p.name, mtu, l.mtu)
				} else {
					n.cfg.Logf("[%s] the path carries the full MTU %d again", l.p.name, mtu)
				}
				l.mss.Store(uint32(mtu - 40))
				l.sess.SetMaxPayload(mtu)
				if l.p.active() == l {
					n.sizeDevice(l.p, mtu)
				}
			}
		}
	}
}

// jitter spreads d by ±25 % so probes do not form a fixed heartbeat.
func jitter(d time.Duration) time.Duration {
	return d*3/4 + time.Duration(rand.Int64N(int64(d)/2+1))
}

// sizeDevice sets the site's TUN MTU, if it differs.
func (n *Node) sizeDevice(p *peer, mtu int) {
	dev := p.device()
	if dev == nil || int(p.mtu.Load()) == mtu {
		return
	}
	if err := dev.SetMTU(mtu); err != nil {
		n.cfg.Logf("[%s] interface MTU: %v", p.name, err)
		return
	}
	p.mtu.Store(int32(mtu))
}

func ip4(v uint32) [4]byte { return [4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)} }

func u32(a [4]byte) uint32 {
	return uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])
}

func addrU32(a netip.Addr) uint32 {
	if !a.Is4() {
		return 0
	}
	return u32(a.As4())
}
