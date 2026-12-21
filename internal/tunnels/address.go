package tunnels

import (
	"crypto/sha256"
	"fmt"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"
	"sync"

	"vpngw/internal/mesh"
	"vpngw/internal/mesh/keys"
)

// The overlay address. Set by hand (TUNNEL_ADDRESS) it never moves. Else it
// is derived from the node key once and kept in the database, so a new key
// keeps it; when another node of the mesh has the same address, one of the
// two moves to the next free candidate of its key: the one with an
// automatic address if the other's is set by hand, else the one whose key
// sorts higher. A node joining through an invitation gets a free address
// from the inviting node instead of a refusal.

const kvAddress = "tunnel/address"

// maxCandidates bounds the search for a free address (the mesh would have
// to hold thousands of nodes to exhaust it).
const maxCandidates = 4096

// addressCandidate is the i-th automatic address of a node key: 10.255.x.y
// with y in 1..254. Candidate 0 is the address nodes always derived.
func addressCandidate(pub string, i int) netip.Addr {
	in := pub
	if i > 0 {
		in += "#" + strconv.Itoa(i)
	}
	h := sha256.Sum256([]byte(in))
	return netip.AddrFrom4([4]byte{10, 255, h[0], h[1]%254 + 1})
}

// freeAddress is the first candidate of the key that taken does not hold.
func freeAddress(pub string, taken func(netip.Addr) bool) (netip.Addr, bool) {
	for i := range maxCandidates {
		if a := addressCandidate(pub, i); !taken(a) {
			return a, true
		}
	}
	return netip.Addr{}, false
}

// addrCache keeps the automatic address between reads of the database.
type addrCache struct {
	mu   sync.Mutex
	addr netip.Addr
}

// autoAddress returns the kept automatic address, deriving and keeping it
// on first use.
func (m *Manager) autoAddress() netip.Addr {
	m.addr.mu.Lock()
	defer m.addr.mu.Unlock()
	if m.addr.addr.IsValid() {
		return m.addr.addr
	}
	if b, err := m.Store.GetKV(kvAddress); err == nil {
		if a, err := netip.ParseAddr(strings.TrimSpace(string(b))); err == nil && a.Is4() {
			m.addr.addr = a
			return a
		}
	}
	pub := m.PublicKey()
	if pub == "" {
		return addressCandidate("", 0) // no key: nothing runs anyway
	}
	a := addressCandidate(pub, 0)
	if err := m.Store.PutKV(kvAddress, []byte(a.String())); err != nil {
		slog.Error("keep the overlay address", "err", err)
		return a
	}
	m.addr.addr = a
	return a
}

// setAutoAddress keeps a new automatic address.
func (m *Manager) setAutoAddress(a netip.Addr) error {
	m.addr.mu.Lock()
	defer m.addr.mu.Unlock()
	if err := m.Store.PutKV(kvAddress, []byte(a.String())); err != nil {
		return err
	}
	m.addr.addr = a
	return nil
}

// addressFixed reports whether TUNNEL_ADDRESS sets the address.
func (m *Manager) addressFixed() bool {
	_, err := parseAddress(m.Cfg.Str("TUNNEL_ADDRESS"))
	return err == nil
}

// mustMove decides whether this node gives way to other, which announces
// the same address: never with an address set by hand; always when the
// other's is set by hand; else when this node's key sorts higher.
func mustMove(selfKey string, selfFixed bool, other mesh.NodeStatus) bool {
	switch {
	case selfFixed:
		return false
	case other.AddrFixed:
		return true
	}
	return selfKey > other.Key
}

// resolveClash moves this node's automatic address when another node of
// nodes announces it and this node has to give way (mustMove); it returns
// the new address, or an invalid one when nothing moves.
func (m *Manager) resolveClash(nodes []mesh.NodeStatus) (netip.Addr, string) {
	if m.addressFixed() {
		return netip.Addr{}, ""
	}
	self, _ := m.NodeAddress()
	key := m.PublicKey()
	var with string
	for _, s := range nodes {
		if !s.Self && s.Addr == self.Addr() && mustMove(key, false, s) {
			with = s.Name
			break
		}
	}
	if with == "" {
		return netip.Addr{}, ""
	}
	taken := map[netip.Addr]bool{}
	for _, s := range nodes {
		if s.Addr.IsValid() {
			taken[s.Addr] = true
		}
	}
	a, ok := freeAddress(key, func(a netip.Addr) bool { return taken[a] })
	if !ok {
		return netip.Addr{}, ""
	}
	if err := m.setAutoAddress(a); err != nil {
		slog.Error("move the overlay address", "err", err)
		return netip.Addr{}, ""
	}
	return a, with
}

// checkAddress runs resolveClash on the running node's view and restarts the
// node with the new address.
func (m *Manager) checkAddress() {
	old, _ := m.NodeAddress()
	a, with := m.resolveClash(m.Nodes())
	if !a.IsValid() {
		return
	}
	msg := fmt.Sprintf("overlay address %s is also used by node %s: this node moved to %s", old.Addr(), with, a)
	slog.Warn(msg)
	m.audit("warn", msg)
	m.Restart()
}

// AddressClashes lists overlay addresses that several nodes announce and
// that no node will move away from (all of them set by hand).
func (m *Manager) AddressClashes() []string {
	byAddr := map[netip.Addr][]mesh.NodeStatus{}
	for _, s := range m.Nodes() {
		if s.Addr.IsValid() {
			byAddr[s.Addr] = append(byAddr[s.Addr], s)
		}
	}
	var out []string
	for a, ns := range byAddr {
		if len(ns) < 2 {
			continue
		}
		fixed := true
		var names []string
		for _, s := range ns {
			fixed = fixed && s.AddrFixed
			names = append(names, s.Name)
		}
		if fixed {
			out = append(out, fmt.Sprintf("Nodes %s all have overlay address %s set by hand (TUNNEL_ADDRESS): give each its own, or clear it to let them choose.",
				strings.Join(names, ", "), a))
		}
	}
	return out
}

// joinerAddress is the address a joining node uses: its own if no other node
// has it, else (when automatic) a free candidate of its key; ok is false when
// it is taken and set by hand there.
func (m *Manager) joinerAddress(key string, addr netip.Addr, auto bool) (use netip.Addr, taker string, ok bool) {
	taken := map[netip.Addr]string{}
	for _, s := range m.Nodes() {
		if s.Key != key && s.Addr.IsValid() {
			taken[s.Addr] = s.Name
		}
	}
	if self, _ := m.NodeAddress(); self.IsValid() {
		if _, ok := taken[self.Addr()]; !ok {
			taken[self.Addr()] = m.SiteName()
		}
	}
	t, clash := taken[addr]
	switch {
	case !addr.IsValid() || !clash:
		return netip.Addr{}, "", true
	case !auto:
		return netip.Addr{}, t, false
	}
	a, found := freeAddress(key, func(a netip.Addr) bool { _, ok := taken[a]; return ok })
	return a, t, found
}

// The path MTU found to each neighbour is kept (by key), so links after a
// restart start with it instead of searching again.

const kvPathMTU = "tunnel/pmtu/"

func (m *Manager) knownPathMTU(key keys.PublicKey) int {
	b, err := m.Store.GetKV(kvPathMTU + key.String())
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return n
}

func (m *Manager) keepPathMTU(key keys.PublicKey, name string, size int) {
	if m.knownPathMTU(key) == size {
		return
	}
	if err := m.Store.PutKV(kvPathMTU+key.String(), []byte(strconv.Itoa(size))); err != nil {
		slog.Error("keep the path MTU", "node", name, "err", err)
	}
}
