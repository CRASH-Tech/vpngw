package mesh

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"syscall"
	"time"

	"vpngw/internal/mesh/keys"
	"vpngw/internal/mesh/noise"
	"vpngw/internal/mesh/transport"
)

// Reason says why a link is not up, for the operator.
type Reason struct {
	Kind string // dns, refused, unreachable, timeout, noanswer, rejected, psk, tls, dead, error, replaced
	Text string // what it means
	Err  string // the underlying error
}

func (r *Reason) Error() string { return r.Text }

var errStopped = errors.New("site removed")

// dialLoop keeps an outbound session to the site: it tries the endpoints in
// order, holds the first that works and, while on a later one, tries the
// earlier ones again from time to time.
func (n *Node) dialLoop(p *peer) {
	backoff := time.Second
	for !p.stopped() {
		l := n.dialAny(p, len(p.conf().Endpoints))
		if l == nil {
			if sleep(p.stop, backoff) {
				return
			}
			backoff = min(backoff*2, 30*time.Second)
			continue
		}
		backoff = time.Second
		n.holdOutbound(p, l)
		if sleep(p.stop, time.Second) {
			return
		}
	}
}

// dialAny dials the first count endpoints in order and returns the first
// established link, or nil.
func (n *Node) dialAny(p *peer, count int) *link {
	for i := 0; i < count && !p.stopped(); i++ {
		l, err := n.dialEndpoint(p, i)
		if err == nil {
			return l
		}
		if errors.Is(err, errStopped) {
			return nil
		}
		why := classify(err, p.conf().Endpoints[i])
		if p.attempt(i, why) {
			n.cfg.Logf("[%s] connect to %s failed: %s (%v)", p.name, p.conf().Endpoints[i], why.Text, err)
		}
	}
	return nil
}

// holdOutbound waits until the outbound link l ends. While l uses a later
// endpoint it tries the earlier ones every FailbackEvery and moves to the
// first that answers.
func (n *Node) holdOutbound(p *peer, l *link) {
	t := time.NewTicker(n.cfg.FailbackEvery)
	defer t.Stop()
	for {
		select {
		case <-p.stop:
			return
		case <-l.done:
			return
		case <-t.C:
			if l.endpoint == 0 {
				continue
			}
			if nl := n.dialAny(p, l.endpoint); nl != nil {
				n.cfg.Logf("[%s] moved back to %s", p.name, p.conf().Endpoints[nl.endpoint])
				l = nl
			}
		}
	}
}

// dialEndpoint connects to endpoint i and starts the link.
func (n *Node) dialEndpoint(p *peer, i int) (*link, error) {
	pc := p.conf()
	ep := pc.Endpoints[i]
	sess, sh, err := n.connect(p, pc, ep)
	if err != nil {
		return nil, err
	}
	if v := version(sh.Version); v < ProtocolVersion {
		sess.Close()
		return nil, versionError(v)
	}
	l := n.newLink(p, true, sess, ep.Transport, version(sh.Version), linkMTU(n.cfg.MTU, sh.MTU))
	l.endpoint = i
	l.remote = ep.Addr
	l.closeFn = func() { sess.Close() }
	if !p.adopt(l) {
		return nil, errStopped
	}
	n.startLink(l)
	go func() {
		for {
			kind, data, err := sess.Read()
			if err != nil {
				l.closeWith(brokenLink(err, ep))
				return
			}
			n.receive(l, kind, data)
		}
	}()
	n.cfg.Logf("[%s] connected to %s (node %s, mtu %d)", p.name, ep, sh.Name, l.mtu)
	if l.mtu < n.cfg.MTU {
		n.cfg.Logf("[%s] the site's MTU %d is below ours (%d): the link uses %d", p.name, sh.MTU, n.cfg.MTU, l.mtu)
	}
	return l, nil
}

// handshakeError marks an error of the noise handshake (after the transport
// connected), for classify.
type handshakeError struct{ err error }

func (e handshakeError) Error() string { return e.err.Error() }
func (e handshakeError) Unwrap() error { return e.err }

// connect opens the transport to ep and runs the initiator handshake.
func (n *Node) connect(p *peer, pc *PeerConfig, ep Endpoint) (noise.Tunnel, *serverHello, error) {
	hello := newClientHello(n.cfg.Name, n.cfg.MTU, nil)
	return handshake(ep, n.cfg.PrivateKey, p.pub, p.psk, hello, n.cfg.FwMark, n.cfg.HandshakeWait, pc.SNI, pc.TLSInsecure)
}

// handshake opens the transport to ep and runs the initiator handshake with
// static as our key: the node's own, or a join key.
func handshake(ep Endpoint, static keys.PrivateKey, remote keys.PublicKey, psk [32]byte, hello []byte, fwmark int, wait time.Duration,
	sni string, tlsInsecure bool) (noise.Tunnel, *serverHello, error) {
	var conn net.Conn
	var err error
	switch ep.Transport {
	case UDP:
		conn, err = transport.ClientDialer("udp", fwmark).Dial("udp", ep.Addr)
	case AEAD:
		conn, err = transport.NewTCPClient(fwmark).Dial(ep.Addr)
	case TLS:
		conn, err = transport.NewTLSClient(sni, tlsInsecure, fwmark).Dial(ep.Addr)
	}
	if err != nil {
		return nil, nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(wait))
	var sess noise.Tunnel
	var payload []byte
	if ep.Transport == UDP {
		sess, payload, err = noise.InitiatePacket(conn, static, remote, psk, hello)
	} else {
		sess, payload, err = noise.Initiate(conn, static, remote, psk, hello)
	}
	if err != nil {
		conn.Close()
		return nil, nil, handshakeError{err}
	}
	_ = conn.SetDeadline(time.Time{})
	sh, err := parseServerHello(payload)
	if err != nil {
		sess.Close()
		return nil, nil, handshakeError{err}
	}
	return sess, sh, nil
}

// classify turns a dial or handshake error into a reason the operator can act on.
func classify(err error, ep Endpoint) *Reason {
	var given *Reason
	if errors.As(err, &given) {
		return given
	}
	r := &Reason{Err: err.Error()}
	var dnsErr *net.DNSError
	var hs handshakeError
	inHandshake := errors.As(err, &hs)
	var tlsErr *tls.CertificateVerificationError
	var recordErr tls.RecordHeaderError
	switch {
	case errors.As(err, &dnsErr):
		r.Kind, r.Text = "dns", "the name does not resolve"
	case errors.Is(err, syscall.ECONNREFUSED):
		r.Kind = "refused"
		if ep.Transport == UDP {
			r.Text = "nothing listens on this UDP port (ICMP port unreachable)"
		} else {
			r.Text = "connection refused: nothing listens on this port"
		}
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		r.Kind, r.Text = "unreachable", "no route to the host"
	case errors.Is(err, noise.ErrPSKMismatch):
		r.Kind, r.Text = "psk", "PSK mismatch: the site knows this node's key but uses another PSK"
	case errors.As(err, &tlsErr), !inHandshake && ep.Transport == TLS && errors.As(err, &recordErr):
		r.Kind, r.Text = "tls", "TLS handshake failed"
	case isTimeout(err) && !inHandshake:
		r.Kind, r.Text = "timeout", "TCP connect timed out: wrong address or port, or a firewall drops it"
	case isTimeout(err):
		if ep.Transport == UDP {
			r.Kind, r.Text = "noanswer", "no answer: the site does not know this node's key, has another key itself, or a firewall drops the traffic"
		} else {
			r.Kind, r.Text = "noanswer", "connected, but no handshake answer: the site does not know this node's key or has another key itself"
		}
	case inHandshake && (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET)):
		r.Kind, r.Text = "rejected", "the site closed the connection in the handshake: it does not know this node's key, or has another key itself"
	case !inHandshake && ep.Transport == TLS:
		r.Kind, r.Text = "tls", "TLS handshake failed"
	default:
		r.Kind, r.Text = "error", err.Error()
	}
	return r
}

// brokenLink is why an established link failed to read.
func brokenLink(err error, ep Endpoint) *Reason {
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return classify(err, ep)
	case isTimeout(err):
		return &Reason{Kind: "dead", Text: "silent for too long", Err: err.Error()}
	case errors.Is(err, io.EOF), errors.Is(err, syscall.ECONNRESET):
		return &Reason{Kind: "closed", Text: "the site closed the connection", Err: err.Error()}
	}
	return &Reason{Kind: "error", Text: "the connection broke", Err: err.Error()}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.Is(err, os.ErrDeadlineExceeded) || errors.As(err, &ne) && ne.Timeout()
}

// sleep waits for d or until quit is closed; true if quit.
func sleep(quit <-chan struct{}, d time.Duration) bool {
	tm := time.NewTimer(d)
	defer tm.Stop()
	select {
	case <-quit:
		return true
	case <-tm.C:
		return false
	}
}

func netipPrefix32(a netip.Addr) netip.Prefix { return netip.PrefixFrom(a, 32) }
