// Package ipam allocates client addresses: from the site's ranges of the
// session's protocol, or from its IdP group's range (vpnPool).
package ipam

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
)

// ErrExhausted is returned when a pool has no free address.
var ErrExhausted = errors.New("address pool exhausted")

// Pool hands out host addresses of a prefix. The network address, the
// first host (used by the VPN server itself) and the broadcast address are
// never allocated.
type Pool struct {
	mu     sync.Mutex
	prefix netip.Prefix
	used   map[netip.Addr]string
	next   netip.Addr
}

// NewPool creates a pool.
func NewPool(p netip.Prefix) *Pool {
	p = p.Masked()
	return &Pool{prefix: p, used: map[netip.Addr]string{}, next: p.Addr().Next().Next()}
}

// Prefix returns the pool prefix.
func (p *Pool) Prefix() netip.Prefix { return p.prefix }

// Gateway returns the server-side address of the pool.
func (p *Pool) Gateway() netip.Addr { return p.prefix.Addr().Next() }

// Size returns the number of allocatable addresses.
func (p *Pool) Size() int { return (1 << (32 - p.prefix.Bits())) - 3 }

// Used returns the number of allocated addresses.
func (p *Pool) Used() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.used)
}

func (p *Pool) valid(a netip.Addr) bool {
	if !p.prefix.Contains(a) {
		return false
	}
	first := p.prefix.Addr()
	if a == first || a == first.Next() {
		return false
	}
	last := lastAddr(p.prefix)
	return a != last
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().As4()
	host := uint32(1)<<(32-p.Bits()) - 1
	v := (uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])) | host
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// Allocate returns a free address tagged with owner. Addresses are handed
// out round-robin so a released address is not immediately reused.
func (p *Pool) Allocate(owner string) (netip.Addr, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.used) >= p.Size() {
		return netip.Addr{}, ErrExhausted
	}
	a := p.next
	for i := 0; i < p.Size()+3; i++ {
		if !p.valid(a) {
			a = p.prefix.Addr().Next().Next()
		}
		if _, taken := p.used[a]; !taken {
			p.used[a] = owner
			p.next = a.Next()
			return a, nil
		}
		a = a.Next()
	}
	return netip.Addr{}, ErrExhausted
}

// Reserve marks a specific address as used (e.g. on restart recovery).
func (p *Pool) Reserve(a netip.Addr, owner string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.valid(a) {
		return fmt.Errorf("%s is not in pool %s", a, p.prefix)
	}
	if o, taken := p.used[a]; taken && o != owner {
		return fmt.Errorf("%s already used by %s", a, o)
	}
	p.used[a] = owner
	return nil
}

// Release frees an address.
func (p *Pool) Release(a netip.Addr) {
	p.mu.Lock()
	delete(p.used, a)
	p.mu.Unlock()
}

// Owner returns who holds an address.
func (p *Pool) Owner(a netip.Addr) (string, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	o, ok := p.used[a]
	return o, ok
}

// IPAM holds the site's ranges and the group ranges in use. A range given
// to several protocols is one Pool.
type IPAM struct {
	mu     sync.Mutex
	proto  map[string][]*Pool
	site   []*Pool
	groups map[netip.Prefix]*Pool
	addrs  map[netip.Addr]*Pool
	// OnChange, if set, is called (without locks held) when the ranges in
	// use change: a group range got its first session or lost its last.
	OnChange func()
}

// New creates the site's ranges: each protocol's in the order of use.
func New(pools map[string][]netip.Prefix) *IPAM {
	m := &IPAM{proto: map[string][]*Pool{}, groups: map[netip.Prefix]*Pool{}, addrs: map[netip.Addr]*Pool{}}
	byPrefix := map[netip.Prefix]*Pool{}
	protos := make([]string, 0, len(pools))
	for proto := range pools {
		protos = append(protos, proto)
	}
	sort.Strings(protos)
	for _, proto := range protos {
		for _, r := range pools[proto] {
			r = r.Masked()
			p := byPrefix[r]
			if p == nil {
				p = NewPool(r)
				byPrefix[r] = p
				m.site = append(m.site, p)
			}
			m.proto[proto] = append(m.proto[proto], p)
		}
	}
	sort.Slice(m.site, func(i, j int) bool { return m.site[i].prefix.Addr().Less(m.site[j].prefix.Addr()) })
	return m
}

// First returns a protocol's first range: the daemons' nominal subnet
// (their own end of the tunnels is its first host).
func (m *IPAM) First(proto string) *Pool {
	if rs := m.proto[proto]; len(rs) > 0 {
		return rs[0]
	}
	return nil
}

// Ranges returns a protocol's site ranges in the order of use.
func (m *IPAM) Ranges(proto string) []*Pool { return m.proto[proto] }

// Site returns every site range once.
func (m *IPAM) Site() []*Pool { return m.site }

// CheckGroup reports why a group range cannot be used: it overlaps a site
// range, or a different group range that has sessions.
func (m *IPAM) CheckGroup(g netip.Prefix) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.checkGroup(g.Masked())
}

func (m *IPAM) checkGroup(g netip.Prefix) error {
	for _, p := range m.site {
		if p.prefix.Overlaps(g) {
			return fmt.Errorf("the group pool %s overlaps the site pool %s", g, p.prefix)
		}
	}
	for r := range m.groups {
		if r != g && r.Overlaps(g) {
			return fmt.Errorf("the group pool %s overlaps another group's pool %s", g, r)
		}
	}
	return nil
}

// Allocate gives owner an address: from group (an IdP group's vpnPool)
// when valid, else from the protocol's site ranges in order.
func (m *IPAM) Allocate(proto string, group netip.Prefix, owner string) (netip.Addr, *Pool, error) {
	if group.IsValid() {
		group = group.Masked()
		m.mu.Lock()
		if err := m.checkGroup(group); err != nil {
			m.mu.Unlock()
			return netip.Addr{}, nil, err
		}
		p, existed := m.groups[group]
		if !existed {
			p = NewPool(group)
		}
		a, err := p.Allocate(owner)
		if err != nil {
			m.mu.Unlock()
			return netip.Addr{}, nil, fmt.Errorf("%w: the group pool %s", ErrExhausted, group)
		}
		m.groups[group] = p
		m.addrs[a] = p
		m.mu.Unlock()
		if !existed && m.OnChange != nil {
			m.OnChange()
		}
		return a, p, nil
	}
	rs := m.proto[proto]
	if len(rs) == 0 {
		return netip.Addr{}, nil, fmt.Errorf("no address pool for %s", proto)
	}
	for _, p := range rs {
		if a, err := p.Allocate(owner); err == nil {
			m.mu.Lock()
			m.addrs[a] = p
			m.mu.Unlock()
			return a, p, nil
		}
	}
	names := make([]string, len(rs))
	for i, p := range rs {
		names[i] = p.prefix.String()
	}
	return netip.Addr{}, nil, fmt.Errorf("%w: %s", ErrExhausted, strings.Join(names, ", "))
}

// Release frees an address; a group range without sessions is forgotten.
func (m *IPAM) Release(a netip.Addr) {
	m.mu.Lock()
	p := m.addrs[a]
	delete(m.addrs, a)
	gone := false
	if p != nil {
		p.Release(a)
		if g, ok := m.groups[p.prefix]; ok && g == p && p.Used() == 0 {
			delete(m.groups, p.prefix)
			gone = true
		}
	}
	m.mu.Unlock()
	if gone && m.OnChange != nil {
		m.OnChange()
	}
}

// PoolOf returns the range an allocated address came from.
func (m *IPAM) PoolOf(a netip.Addr) *Pool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.addrs[a]
}

// InUse returns the site ranges and the group ranges with sessions.
func (m *IPAM) InUse() []netip.Prefix {
	var out []netip.Prefix
	for _, p := range m.site {
		out = append(out, p.prefix)
	}
	m.mu.Lock()
	for r := range m.groups {
		out = append(out, r)
	}
	m.mu.Unlock()
	slices.SortFunc(out, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	return out
}

// Usage is one range's state.
type Usage struct {
	Prefix    netip.Prefix
	Protocols []string // the protocols using a site range; none: a group's
	Used      int
	Size      int
}

// Usage returns the site ranges and the group ranges in use.
func (m *IPAM) Usage() []Usage {
	var out []Usage
	for _, p := range m.site {
		u := Usage{Prefix: p.prefix, Used: p.Used(), Size: p.Size()}
		for proto, rs := range m.proto {
			if slices.Contains(rs, p) {
				u.Protocols = append(u.Protocols, proto)
			}
		}
		sort.Strings(u.Protocols)
		out = append(out, u)
	}
	m.mu.Lock()
	var groups []*Pool
	for _, p := range m.groups {
		groups = append(groups, p)
	}
	m.mu.Unlock()
	sort.Slice(groups, func(i, j int) bool { return groups[i].prefix.Addr().Less(groups[j].prefix.Addr()) })
	for _, p := range groups {
		out = append(out, Usage{Prefix: p.prefix, Used: p.Used(), Size: p.Size()})
	}
	return out
}
