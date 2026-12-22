package mesh

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"vpngw/internal/mesh/keys"
	"vpngw/internal/mesh/noise"
	"vpngw/internal/mesh/sockopt"
	"vpngw/internal/mesh/transport"
)

// admission is what the authorizer decided about an initiator: a
// neighbour, or a node asking to join (answered in the handshake).
type admission struct {
	p    *peer
	join bool
}

// authorizer admits configured neighbours by public key (the response tells
// it this node's name, MTU and protocol version) and answers join requests
// made with the join key of an invitation (see OnJoin).
func (n *Node) authorizer(adm *admission) noise.Authorizer {
	return func(pub keys.PublicKey, payload []byte) (psk [32]byte, response []byte, ok bool) {
		if p := n.set.Load().byKey[pub]; p != nil {
			adm.p = p
			return p.psk, marshal(serverHello{MTU: n.cfg.MTU, Version: ProtocolVersion, Name: n.cfg.Name, Pad: randBytes(200)}), true
		}
		if n.OnJoin == nil {
			return psk, nil, false
		}
		h, err := parseClientHello(payload)
		if err != nil || h.Join == nil {
			return psk, nil, false
		}
		ans := n.OnJoin(pub, *h.Join, version(h.Version))
		if ans == nil {
			return psk, nil, false
		}
		adm.join = true
		return psk, marshal(serverHello{MTU: n.cfg.MTU, Version: ProtocolVersion, Name: n.cfg.Name, Join: ans, Pad: randBytes(200)}), true
	}
}

// accepted starts an inbound session: it checks the site's hello, creates
// the link, lets attach register it with the listener (returning how to
// release the transport) and adopts it; nil if refused.
func (n *Node) accepted(p *peer, sess session, ep Endpoint, remote string, payload []byte, attach func(*link) func()) *link {
	h, err := parseClientHello(payload)
	if err != nil {
		n.rejects.add(n.cfg.Logf, remote, ep.Transport, "hello", "hello refused: "+err.Error(), p.pub)
		return nil
	}
	if v := version(h.Version); v < ProtocolVersion {
		n.rejects.add(n.cfg.Logf, remote, ep.Transport, "version", versionError(v).Text, p.pub)
		return nil
	}
	l := n.newLink(p, false, sess, ep.Transport, version(h.Version), linkMTU(n.cfg.MTU, h.MTU))
	l.remote = remote
	l.endpoint = -1
	l.closeFn = attach(l)
	if !p.adopt(l) {
		return nil
	}
	n.startLink(l)
	n.cfg.Logf("[%s] connected from %s (%s, mtu %d)", p.name, remote, ep.Transport, l.mtu)
	return l
}

// listenStream accepts sites over the aead or tls transport.
func (n *Node) listenStream(ep Endpoint, errc chan<- error) (func(), error) {
	var tr transport.Transport
	switch ep.Transport {
	case AEAD:
		tr = transport.NewTCP()
	case TLS:
		cert, err := transport.LoadOrCreateCert("", "", n.cfg.TLSHost)
		if err != nil {
			return nil, fmt.Errorf("tls certificate: %w", err)
		}
		tr = transport.NewTLSServer(cert)
	default:
		return nil, fmt.Errorf("unknown transport %q", ep.Transport)
	}
	ln, err := tr.Listen(ep.Addr)
	if err != nil {
		return nil, err
	}
	n.cfg.Logf("listening on %s", ep)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				select {
				case errc <- err:
				default:
				}
				return
			}
			go n.handleConn(ep, conn)
		}
	}()
	return func() { ln.Close() }, nil
}

// handleConn authenticates an incoming stream connection and serves it as
// the site's inbound session.
func (n *Node) handleConn(ep Endpoint, conn net.Conn) {
	remote := conn.RemoteAddr().String()
	_ = conn.SetDeadline(time.Now().Add(n.cfg.HandshakeWait))
	var adm admission
	sess, pub, payload, err := noise.Respond(conn, n.cfg.PrivateKey, n.authorizer(&adm))
	if err != nil {
		n.rejectHandshake(remote, ep.Transport, err, pub)
		conn.Close()
		return
	}
	if adm.join {
		// Answered in the handshake: wait (briefly) for the node to close.
		_ = conn.SetDeadline(time.Now().Add(n.cfg.HandshakeWait))
		_, _ = conn.Read(make([]byte, 1))
		conn.Close()
		return
	}
	p := adm.p
	_ = conn.SetDeadline(time.Time{})
	l := n.accepted(p, sess, ep, remote, payload, func(*link) func() { return func() { conn.Close() } })
	if l == nil {
		conn.Close()
		return
	}
	for {
		kind, data, err := sess.Read()
		if err != nil {
			l.closeWith(brokenLink(err, ep))
			break
		}
		n.receive(l, kind, data)
	}
	n.cfg.Logf("[%s] disconnected (%s)", p.name, remote)
}

// rejectHandshake records why a site could not connect.
func (n *Node) rejectHandshake(remote, tr string, err error, pub keys.PublicKey) {
	switch {
	case errors.Is(err, noise.ErrUnknownPeer):
		if e, ok := n.db.get(pub); ok {
			// A node of the mesh this one has no link with (yet): an
			// automatic link is made on both ends within seconds, or this
			// node keeps the two apart (a disabled link, no automatic links).
			n.rejects.add(n.cfg.Logf, remote, tr, "unknown_key", "node "+e.rec.Name+" of the mesh, not linked with this node (yet)", pub)
			return
		}
		n.rejects.add(n.cfg.Logf, remote, tr, "unknown_key", "unknown key: not a site of this node", pub)
	case errors.Is(err, noise.ErrNotForUs):
		n.rejects.add(n.cfg.Logf, remote, tr, "wrong_node_key", "not for this node's key: the site has another public key for this node (or it is not a site)", keys.PublicKey{})
	default:
		// Scanners and broken connections: not worth a line each.
	}
}

// minHandshakeMsg is the smallest possible message 1 (e + encrypted static +
// empty encrypted payload). Smaller datagrams are never handshakes.
const minHandshakeMsg = 32 + 32 + 16 + 16

// udpIdleTimeout drops an accepted UDP session that has sent nothing (not even
// cover traffic) for this long.
const udpIdleTimeout = 150 * time.Second

// udpListener serves the datagram transport: one socket, demultiplexed by
// the sender's address to the sites' sessions.
type udpListener struct {
	n  *Node
	ep Endpoint
	pc *net.UDPConn

	mu     sync.Mutex
	byAddr map[string]udpSession
}

type udpSession struct {
	l  *link
	ps *noise.PacketSession
}

func (n *Node) listenUDP(ep Endpoint, errc chan<- error) (func(), error) {
	lc := net.ListenConfig{Control: sockopt.UDPControl}
	packetConn, err := lc.ListenPacket(context.Background(), "udp", ep.Addr)
	if err != nil {
		return nil, err
	}
	u := &udpListener{n: n, ep: ep, pc: packetConn.(*net.UDPConn), byAddr: map[string]udpSession{}}
	n.cfg.Logf("listening on %s", ep)
	stop := make(chan struct{})
	go u.reap(stop)
	go func() {
		buf := make([]byte, 65535)
		for {
			m, raddr, err := u.pc.ReadFromUDP(buf)
			if err != nil {
				select {
				case errc <- err:
				default:
				}
				return
			}
			u.handleDatagram(raddr, buf[:m])
		}
	}()
	return func() {
		close(stop)
		u.pc.Close()
	}, nil
}

func (u *udpListener) handleDatagram(addr *net.UDPAddr, datagram []byte) {
	u.mu.Lock()
	s, ok := u.byAddr[addr.String()]
	u.mu.Unlock()
	if ok {
		kind, data, err := s.ps.Open(datagram)
		if err == nil {
			s.l.lastSeen.Store(time.Now().UnixNano())
			u.n.receive(s.l, kind, data)
			return
		}
		// Not for this session. A large datagram may be a new handshake from
		// the same address (the site reconnected); otherwise drop it.
		if len(datagram) < minHandshakeMsg {
			return
		}
	} else if len(datagram) < minHandshakeMsg {
		return
	}
	u.handshake(addr, append([]byte(nil), datagram...), ok)
}

func (u *udpListener) handshake(addr *net.UDPAddr, msg1 []byte, known bool) {
	n := u.n
	var adm admission
	write := func(b []byte) error {
		_, err := u.pc.WriteToUDP(b, addr)
		return err
	}
	ps, pub, payload, err := noise.RespondPacket(msg1, n.cfg.PrivateKey, n.authorizer(&adm), write)
	if err != nil {
		if !known { // stray datagrams of a live session are no handshakes
			n.rejectHandshake(addr.String(), UDP, err, pub)
		}
		return
	}
	if adm.join {
		return // answered in the handshake; no session
	}
	p := adm.p
	key := addr.String()
	u.mu.Lock()
	old := u.byAddr[key]
	u.mu.Unlock()
	if old.l != nil {
		old.l.closeWith(&Reason{Kind: "replaced", Text: "replaced by a new session"})
	}
	// The session is registered before the link starts: the site answers
	// its first probes at once.
	n.accepted(p, ps, u.ep, key, payload, func(l *link) func() {
		l.lastSeen.Store(time.Now().UnixNano())
		u.mu.Lock()
		u.byAddr[key] = udpSession{l: l, ps: ps}
		u.mu.Unlock()
		return func() {
			u.mu.Lock()
			if u.byAddr[key].l == l {
				delete(u.byAddr, key)
			}
			u.mu.Unlock()
		}
	})
}

// reap closes accepted sessions that have gone silent.
func (u *udpListener) reap(stop <-chan struct{}) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		now := time.Now().UnixNano()
		var idle []*link
		u.mu.Lock()
		for _, s := range u.byAddr {
			if now-s.l.lastSeen.Load() > int64(udpIdleTimeout) {
				idle = append(idle, s.l)
			}
		}
		u.mu.Unlock()
		for _, l := range idle {
			l.closeWith(&Reason{Kind: "dead", Text: "silent for " + udpIdleTimeout.String()})
			u.n.cfg.Logf("[%s] timed out (udp)", l.p.name)
		}
	}
}

// Reject is a refused connection attempt, aggregated by source, reason and key.
type Reject struct {
	First, Last time.Time
	From        string // host
	Transport   string
	Kind        string // unknown_key, wrong_node_key, hello, version
	Reason      string
	Key         string // the site's public key, when known
	Count       int
}

const maxRejects = 32

type rejectLog struct {
	mu      sync.Mutex
	entries []Reject
	totals  map[string]uint64 // by kind, since the node started
}

func (r *rejectLog) add(logf func(string, ...any), remote, tr, kind, reason string, pub keys.PublicKey) {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	key := ""
	if pub != (keys.PublicKey{}) {
		key = pub.String()
	}
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.totals == nil {
		r.totals = map[string]uint64{}
	}
	r.totals[kind]++
	for i := range r.entries {
		e := &r.entries[i]
		if e.From == host && e.Reason == reason && e.Key == key && e.Transport == tr {
			e.Count++
			if now.Sub(e.Last) > 10*time.Minute {
				logf("refused %s from %s: %s%s (%d times)", tr, host, reason, keySuffix(key), e.Count)
			}
			e.Last = now
			return
		}
	}
	logf("refused %s from %s: %s%s", tr, host, reason, keySuffix(key))
	r.entries = append(r.entries, Reject{First: now, Last: now, From: host, Transport: tr, Kind: kind, Reason: reason, Key: key, Count: 1})
	if len(r.entries) > maxRejects {
		// Forget the one seen least recently.
		oldest := 0
		for i := range r.entries {
			if r.entries[i].Last.Before(r.entries[oldest].Last) {
				oldest = i
			}
		}
		r.entries = append(r.entries[:oldest], r.entries[oldest+1:]...)
	}
}

func keySuffix(k string) string {
	if k == "" {
		return ""
	}
	return " (key " + k + ")"
}
