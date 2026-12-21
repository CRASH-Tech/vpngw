package mesh

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"vpngw/internal/mesh/flowlog"
	"vpngw/internal/mesh/ipx"
	"vpngw/internal/mesh/keys"
)

// Node is this gateway's end of the links to the sites.
type Node struct {
	cfg    Config
	tunIP  [4]byte
	tunNet string // the tunnel network, told to sites that connect here
	flows  *flowlog.Logger

	set atomic.Pointer[peerSet] // replaced as a whole

	// OnStarted, if set, is called once Run has its listeners up.
	OnStarted func()

	mu      sync.Mutex // serialises changes of the peer set and start/stop
	running bool
	dials   sync.WaitGroup
	rejects rejectLog
}

// peerSet is an immutable snapshot of the sites.
type peerSet struct {
	peers  []*peer
	byKey  map[keys.PublicKey]*peer
	byName map[string]*peer
}

// New builds a node with its sites.
func New(cfg Config, peers []PeerConfig) (*Node, error) {
	cfg.setDefaults()
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	n := &Node{cfg: cfg, tunIP: cfg.Address.Addr().As4(), tunNet: cfg.Address.Masked().String()}
	if cfg.LogConns {
		n.flows = flowlog.New(cfg.Logf)
	}
	set, _, err := n.buildSet(peers)
	if err != nil {
		return nil, err
	}
	n.set.Store(set)
	return n, nil
}

// PublicKey is this node's public key.
func (n *Node) PublicKey() keys.PublicKey { return n.cfg.PrivateKey.Public() }

// buildSet makes the peer set for peers. A site whose sessions stay valid
// (see sessionEqual) keeps its object, and with it its sessions; its other
// changes (NAT, interval) are returned in apply, to run once the set is
// committed.
func (n *Node) buildSet(peers []PeerConfig) (*peerSet, []func(), error) {
	if err := validatePeers(peers); err != nil {
		return nil, nil, err
	}
	old := n.set.Load()
	set := &peerSet{byKey: map[keys.PublicKey]*peer{}, byName: map[string]*peer{}}
	var apply []func()
	for i := range peers {
		pc := peers[i]
		pc.Endpoints = slices.Clone(pc.Endpoints)
		var p *peer
		if old != nil {
			if op := old.byName[pc.Name]; op != nil && sessionEqual(op.conf(), &pc) {
				p = op
				apply = append(apply, func() { op.update(&pc, n.tunIP, n.cfg.Logf) })
			}
		}
		if p == nil {
			p = newPeer(&pc, n.tunIP, n.cfg.Logf)
		}
		set.peers = append(set.peers, p)
		set.byKey[p.pub] = p
		set.byName[p.name] = p
	}
	return set, apply, nil
}

// SetPeers replaces the sites. Unchanged ones keep their sessions; removed or
// changed ones are disconnected (a changed one reconnects with its new
// settings).
func (n *Node) SetPeers(peers []PeerConfig) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	set, apply, err := n.buildSet(peers)
	if err != nil {
		return err
	}
	old := n.set.Swap(set)
	for _, f := range apply {
		f()
	}
	for _, p := range old.peers {
		if set.byName[p.name] != p {
			p.shutdown()
		}
	}
	if n.running {
		for _, p := range set.peers {
			if old.byName[p.name] != p {
				n.startPeer(p)
			}
		}
	}
	return nil
}

// Run starts the listeners and the sites, and blocks until stop is closed or
// a listener fails.
func (n *Node) Run(stop <-chan struct{}) error {
	errc := make(chan error, len(n.cfg.Listen))
	var closers []func()
	defer func() {
		for _, c := range closers {
			c()
		}
	}()
	for _, ep := range n.cfg.Listen {
		var c func()
		var err error
		if ep.Transport == UDP {
			c, err = n.listenUDP(ep, errc)
		} else {
			c, err = n.listenStream(ep, errc)
		}
		if err != nil {
			return fmt.Errorf("listen %s: %w", ep, err)
		}
		closers = append(closers, c)
	}

	n.mu.Lock()
	n.running = true
	for _, p := range n.set.Load().peers {
		n.startPeer(p)
	}
	n.mu.Unlock()
	n.cfg.Logf("node up: %s, %d site(s)", n.cfg.Address, len(n.set.Load().peers))

	quit := make(chan struct{})
	go n.housekeeping(quit)
	if n.OnStarted != nil {
		n.OnStarted()
	}

	var runErr error
	select {
	case <-stop:
	case runErr = <-errc:
	}
	close(quit)
	n.mu.Lock()
	n.running = false
	for _, p := range n.set.Load().peers {
		p.shutdown()
	}
	n.mu.Unlock()
	n.dials.Wait()
	return runErr
}

// startPeer opens the site's TUN and, if it has endpoints, dials it. Called
// with n.mu held while running.
func (n *Node) startPeer(p *peer) {
	n.openInterface(p)
	if len(p.conf().Endpoints) == 0 {
		return
	}
	n.dials.Add(1)
	go func() {
		defer n.dials.Done()
		n.dialLoop(p)
	}()
}

// openInterface creates the site's TUN with the node address and starts
// reading it. A failure is logged; the site then works without it (its
// packets are dropped).
func (n *Node) openInterface(p *peer) {
	name := p.conf().Interface
	if p.stopped() {
		return
	}
	addr := n.cfg.Address.Addr()
	dev, err := n.cfg.OpenDevice(name, netipPrefix32(addr), n.cfg.MTU)
	if err != nil {
		n.cfg.Logf("[%s] interface %s: %v", p.name, name, err)
		return
	}
	p.mtu.Store(int32(n.cfg.MTU))
	p.dev.Store(&devRef{dev})
	n.cfg.Logf("[%s] tun %s up (mtu %d): traffic routed into it goes to the site", p.name, dev.Name(), n.cfg.MTU)
	go n.interfaceReader(p, dev)
}

// interfaceReader sends every packet read from the site's TUN to the site,
// whatever its destination (the host chose this interface), until the
// device is closed.
func (n *Node) interfaceReader(p *peer, dev Device) {
	buf := make([]byte, 65535)
	for {
		m, err := dev.Read(buf)
		if err != nil {
			if !errors.Is(err, os.ErrClosed) {
				n.cfg.Logf("[%s] tun %s read: %v", p.name, dev.Name(), err)
			}
			return
		}
		pkt := buf[:m]
		if ipx.Version(pkt) != 4 || m < 20 {
			continue // IPv6 (e.g. router solicitations): not carried
		}
		if n.flows != nil {
			n.flows.Seen(pkt, "via "+p.name)
		}
		p.send(append([]byte(nil), pkt...), n.tunIP)
	}
}

// housekeeping drops idle NAT mappings and logged flows until quit is closed.
func (n *Node) housekeeping(quit <-chan struct{}) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-quit:
			return
		case <-t.C:
			for _, p := range n.set.Load().peers {
				if nt := p.natTable(); nt != nil {
					nt.Expire()
				}
			}
			if n.flows != nil {
				n.flows.Expire()
			}
		}
	}
}
