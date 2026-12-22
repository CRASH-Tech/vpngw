package mesh

import (
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"vpngw/internal/mesh/flowlog"
	"vpngw/internal/mesh/keys"
)

// Node is this gateway's place in the mesh: its links to the neighbours, the
// records of all nodes, the paths to them and a TUN per node.
type Node struct {
	cfg   Config
	tunIP [4]byte // overlay address
	flows *flowlog.Logger

	set     atomic.Pointer[peerSet]   // neighbours; replaced as a whole
	remotes atomic.Pointer[remoteSet] // all other nodes; replaced as a whole
	db      *lsdb
	self    atomic.Pointer[selfRecord]

	routeMu sync.Mutex // serialises recompute
	routes  map[keys.PublicKey]route
	lastSig string
	kickc   chan struct{}

	expMu   sync.Mutex
	exports []netip.Prefix
	acl     []string
	public  []string
	sources Sources
	about   About

	listenFailed map[Endpoint]string // listeners that could not be opened (ListenSoft), why

	transit atomic.Uint64 // bytes passed on for other nodes
	dropped atomic.Uint64 // frames without a way on

	// OnStarted, if set, is called once Run has its listeners up and the
	// neighbours' interfaces exist.
	OnStarted func()
	// OnChange, if set, is called (in a goroutine) when nodes, their
	// interfaces, reachability or exports change.
	OnChange func()
	// OnJoin, if set, answers a node that connects with a key that is no
	// neighbour's and asks to join the mesh: invite is that key, version the
	// node's protocol version. It returns nil when invite is not the key of
	// an invitation of this node (the attempt is then refused as an unknown
	// key), else the answer: this node's name and the PSK of the link once
	// the node is stored as a neighbour, or why it is refused. A request may
	// come again (a lost answer): give the same answer.
	OnJoin func(invite keys.PublicKey, req JoinRequest, version int) *JoinAnswer
	// OnQuery, if set, answers queries of other nodes (see Query).
	OnQuery QueryHandler
	// OnRekey, if set, decides on a neighbour's new key (see Rekey);
	// without it new keys are refused.
	OnRekey RekeyHandler

	rpc      rpcState
	rekeys   rekeyWaiters
	sessions atomic.Int64 // VPN sessions here, told in the record

	mu      sync.Mutex // serialises changes of the peer set and start/stop
	running atomic.Bool
	dials   sync.WaitGroup
	rejects rejectLog
}

// peerSet is an immutable snapshot of the neighbours.
type peerSet struct {
	peers  []*peer
	byKey  map[keys.PublicKey]*peer
	byName map[string]*peer
}

// New builds a node with its neighbours.
func New(cfg Config, peers []PeerConfig) (*Node, error) {
	cfg.setDefaults()
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	n := &Node{cfg: cfg, tunIP: cfg.Address.Addr().As4(), db: newLSDB(), kickc: make(chan struct{}, 1),
		exports: slices.Clone(cfg.Exports), acl: slices.Clone(cfg.ACL), public: slices.Clone(cfg.Public),
		sources: cloneSources(cfg.Sources), about: cfg.About}
	if cfg.LogConns {
		n.flows = flowlog.New(cfg.Logf)
	}
	n.remotes.Store(emptyRemotes)
	set, _, err := n.buildSet(peers)
	if err != nil {
		return nil, err
	}
	n.set.Store(set)
	return n, nil
}

// SetSessions sets the number of VPN sessions this node tells in its record
// (with the next periodic refresh).
func (n *Node) SetSessions(count int) { n.sessions.Store(int64(count)) }

// PublicKey is this node's public key.
func (n *Node) PublicKey() keys.PublicKey { return n.cfg.PrivateKey.Public() }

// buildSet makes the peer set for peers. A neighbour whose sessions stay
// valid (see sessionEqual) keeps its object, and with it its sessions; a new
// interval is returned in apply, to run once the set is committed.
func (n *Node) buildSet(peers []PeerConfig) (*peerSet, []func(), error) {
	if err := validatePeers(peers); err != nil {
		return nil, nil, err
	}
	for _, p := range peers {
		if p.PublicKey == n.PublicKey() {
			return nil, nil, fmt.Errorf("site %q has this node's own key", p.Name)
		}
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
				apply = append(apply, func() { op.cfg.Store(&pc) })
			}
		}
		if p == nil {
			p = newPeer(&pc)
			p.onDown = n.kick
		}
		set.peers = append(set.peers, p)
		set.byKey[p.pub] = p
		set.byName[p.name] = p
	}
	return set, apply, nil
}

// SetPeers replaces the neighbours. Unchanged ones keep their sessions;
// removed or changed ones are disconnected (a changed one reconnects with
// its new settings).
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
	if n.running.Load() {
		for _, p := range set.peers {
			if old.byName[p.name] != p {
				n.startPeer(p)
			}
		}
		n.recompute()
	}
	return nil
}

// Run starts the listeners, the neighbours and the router, and blocks until
// stop is closed or a listener fails.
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
			if n.cfg.ListenSoft {
				n.cfg.Logf("listen %s: %v: this node does not accept links there", ep, err)
				n.expMu.Lock()
				if n.listenFailed == nil {
					n.listenFailed = map[Endpoint]string{}
				}
				n.listenFailed[ep] = fmt.Sprintf("listen %s: %v", ep, err)
				n.expMu.Unlock()
				continue
			}
			return fmt.Errorf("listen %s: %w", ep, err)
		}
		closers = append(closers, c)
	}

	n.mu.Lock()
	n.running.Store(true)
	for _, p := range n.set.Load().peers {
		n.startPeer(p)
	}
	n.mu.Unlock()
	n.recompute() // the neighbours' interfaces exist from now on
	n.cfg.Logf("node %s up: overlay address %s, %d neighbour(s)", n.cfg.Name, n.cfg.Address.Addr(), len(n.set.Load().peers))

	quit := make(chan struct{})
	go n.router(quit)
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
	n.running.Store(false)
	for _, p := range n.set.Load().peers {
		p.shutdown()
	}
	n.mu.Unlock()
	n.dials.Wait()
	n.routeMu.Lock()
	for _, r := range n.remotes.Load().byKey {
		r.close()
	}
	n.remotes.Store(emptyRemotes)
	n.routeMu.Unlock()
	return runErr
}

// startPeer dials the neighbour if it has endpoints. Called with n.mu held
// while running.
func (n *Node) startPeer(p *peer) {
	if len(p.conf().Endpoints) == 0 {
		return
	}
	n.dials.Add(1)
	go func() {
		defer n.dials.Done()
		n.dialLoop(p)
	}()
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
			for _, r := range n.remotes.Load().byKey {
				r.nat.Expire()
			}
			if n.flows != nil {
				n.flows.Expire()
			}
		}
	}
}
