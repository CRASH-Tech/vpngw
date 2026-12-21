package mesh

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"

	"vpngw/internal/mesh/ipx"
	"vpngw/internal/mesh/keys"
	"vpngw/internal/mesh/nat"
	"vpngw/internal/mesh/noise"
)

// frameTTL bounds how many nodes a frame crosses (loops while paths change).
const frameTTL = 16

// remote is another node of the mesh as a destination: a neighbour or a node
// further away. It has a TUN of its own: what the host routes into it goes
// to that node, wherever it is, and what the node sends comes out of it.
// Clients' traffic to it leaves with this node's overlay address (NAT),
// except from the sources it takes untranslated (its ROUTED_SOURCES).
type remote struct {
	key   keys.PublicKey
	name  string
	iface string

	addr atomic.Uint32 // its overlay address; 0 until its record is known
	dev  atomic.Pointer[devRef]
	mtu  atomic.Int32 // the TUN's MTU now
	mss  atomic.Uint32
	nat  *nat.Table
	rt   atomic.Pointer[routeState] // nil: unreachable
	// routed are the sources it takes with their own addresses (from its
	// record): no NAT for them, either way.
	routed atomic.Pointer[[]netip.Prefix]

	rx, tx atomic.Uint64 // bytes from and to it (end to end)

	stopOnce sync.Once
}

type devRef struct{ d Device }

// routeState is how a remote is reached now.
type routeState struct {
	next *peer // the neighbour to send to; the remote itself when direct
	hops int
	cost int
	mtu  int    // largest packet to the remote
	path string // see route.path
}

func newRemote(key keys.PublicKey, name, iface string, tunIP [4]byte, logf func(string, ...any)) *remote {
	r := &remote{key: key, name: name, iface: iface, nat: nat.New(tunIP)}
	r.nat.Warn = func(msg string) { logf("[%s] warning: %s", name, msg) }
	return r
}

// untranslated reports whether a client address reaches the remote with its
// own address (the remote lists it in its routed sources).
func (r *remote) untranslated(a [4]byte) bool {
	ps := r.routed.Load()
	if ps == nil {
		return false
	}
	addr := netip.AddrFrom4(a)
	for _, p := range *ps {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func (r *remote) device() Device {
	if d := r.dev.Load(); d != nil {
		return d.d
	}
	return nil
}

func (r *remote) close() {
	r.stopOnce.Do(func() {
		if d := r.dev.Swap(nil); d != nil {
			d.d.Close()
		}
	})
}

// remoteSet is an immutable snapshot of the remotes, replaced as a whole.
type remoteSet struct {
	byKey  map[keys.PublicKey]*remote
	byAddr map[uint32]*remote
}

var emptyRemotes = &remoteSet{byKey: map[keys.PublicKey]*remote{}, byAddr: map[uint32]*remote{}}

// openDevice creates the remote's TUN with the node address and starts
// reading it. A failure is logged; the remote then has no interface (its
// packets are dropped).
func (n *Node) openDevice(r *remote, mtu int) {
	dev, err := n.cfg.OpenDevice(r.iface, netipPrefix32(n.cfg.Address.Addr()), mtu)
	if err != nil {
		n.cfg.Logf("[%s] interface %s: %v", r.name, r.iface, err)
		return
	}
	r.mtu.Store(int32(mtu))
	r.mss.Store(uint32(mtu - 40))
	r.dev.Store(&devRef{dev})
	go n.interfaceReader(r, dev)
}

// interfaceReader sends every packet read from the remote's TUN to the
// remote, whatever its destination (the host chose this interface), until
// the device is closed.
func (n *Node) interfaceReader(r *remote, dev Device) {
	buf := make([]byte, 65535)
	for {
		m, err := dev.Read(buf)
		if err != nil {
			if !errors.Is(err, os.ErrClosed) {
				n.cfg.Logf("[%s] tun %s read: %v", r.name, dev.Name(), err)
			}
			return
		}
		pkt := buf[:m]
		if ipx.Version(pkt) != 4 || m < 20 {
			continue // IPv6 (e.g. router solicitations): not carried
		}
		if n.flows != nil {
			n.flows.Seen(pkt, "to "+r.name)
		}
		n.send(r, append([]byte(nil), pkt...))
	}
}

// send passes a packet to a remote: plain to a neighbour, framed to a node
// behind one. Dropped while the remote is unreachable.
func (n *Node) send(r *remote, pkt []byte) {
	rs := r.rt.Load()
	if rs == nil {
		return
	}
	l := rs.next.active()
	if l == nil {
		return
	}
	// Clients' traffic leaves with this node's overlay address, unless the
	// remote takes the source as it is.
	if !r.untranslated([4]byte(pkt[12:16])) && !r.nat.Out(pkt) {
		return
	}
	ipx.ClampMSS(pkt, uint16(r.mss.Load()))
	r.tx.Add(uint64(len(pkt)))
	if rs.next.pub == r.key {
		l.enqueue(outPkt{pkt: pkt})
		return
	}
	dst := r.addr.Load()
	if dst == 0 {
		return
	}
	var hdr [noise.FrameHeader]byte
	hdr[1] = frameTTL
	binary.BigEndian.PutUint32(hdr[2:6], dst)
	copy(hdr[6:10], n.tunIP[:])
	l.enqueue(outPkt{pkt: pkt, frame: true, hdr: hdr})
}

// frame handles a frame from a neighbour: delivered here, or passed on.
func (n *Node) frame(data []byte) {
	dst := binary.BigEndian.Uint32(data[2:6])
	src := binary.BigEndian.Uint32(data[6:10])
	pkt := data[noise.FrameHeader:]
	set := n.remotes.Load()
	if dst == u32(n.tunIP) {
		if r := set.byAddr[src]; r != nil {
			n.deliver(r, pkt)
		}
		return
	}
	// Transit: towards dst, one hop fewer to live.
	r := set.byAddr[dst]
	if r == nil || data[1] <= 1 {
		n.dropped.Add(1)
		return
	}
	rs := r.rt.Load()
	if rs == nil {
		n.dropped.Add(1)
		return
	}
	l := rs.next.active()
	if l == nil {
		n.dropped.Add(1)
		return
	}
	var hdr [noise.FrameHeader]byte
	copy(hdr[:], data[:noise.FrameHeader])
	hdr[1]--
	n.transit.Add(uint64(len(pkt)))
	l.enqueue(outPkt{pkt: append([]byte(nil), pkt...), frame: true, hdr: hdr})
}

// deliver writes a packet from a remote to its TUN. What a remote may reach
// is up to the host's firewall (per interface).
func (n *Node) deliver(r *remote, pkt []byte) {
	if ipx.Version(pkt) != 4 || len(pkt) < 20 {
		return
	}
	r.rx.Add(uint64(len(pkt)))
	if !r.untranslated([4]byte(pkt[16:20])) {
		r.nat.In(pkt)
	}
	dev := r.device()
	if dev == nil {
		return // the interface could not be created (logged)
	}
	ipx.ClampMSS(pkt, uint16(r.mss.Load()))
	if n.flows != nil {
		n.flows.Seen(pkt, "from "+r.name)
	}
	if _, err := dev.Write(pkt); err != nil && !errors.Is(err, os.ErrClosed) {
		n.cfg.Logf("[%s] tun write: %v", r.name, err)
	}
}

// setMTU sizes the remote's TUN, if it differs.
func (n *Node) setMTU(r *remote, mtu int) {
	if mtu <= 0 || int(r.mtu.Load()) == mtu {
		return
	}
	r.mss.Store(uint32(mtu - 40))
	dev := r.device()
	if dev == nil {
		return
	}
	if err := dev.SetMTU(mtu); err != nil {
		n.cfg.Logf("[%s] interface MTU: %v", r.name, err)
		return
	}
	r.mtu.Store(int32(mtu))
}
