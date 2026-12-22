package tunnels

import (
	"encoding/base64"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"

	"vpngw/internal/mesh"
	"vpngw/internal/mesh/keys"
	"vpngw/internal/store"
)

// Automatic links: every node of the mesh links with every other one by
// itself, so that a node joined to one node does not depend on it. A node
// that announces automatic links in its record (TUNNEL_AUTO_LINKS, the
// default) and is reachable now gets a link here, stored like any other
// (Source "auto") so that it outlives the nodes it was learnt through: its
// endpoints are those of its record (kept in step with it), its PSK is
// derived from the two node keys (mesh.AutoPSK), so the other end, doing
// the same, accepts it without anything being sent. Where neither end can
// reach the other the link stays down and traffic goes through other
// nodes, as before. Nodes of older versions announce nothing and are left
// as they are.

const sourceAuto = "auto"

// autoLinks reports whether this node links with every node of the mesh.
func (m *Manager) autoLinks() bool { return m.Cfg.Bool("TUNNEL_AUTO_LINKS") }

// autoPSK is the PSK of an automatic link with the node of pub.
func (m *Manager) autoPSK(pub keys.PublicKey) ([32]byte, error) {
	k, err := m.privateKey()
	if err != nil {
		return [32]byte{}, err
	}
	return mesh.AutoPSK(k, pub)
}

// AutoPSK returns the PSK of an automatic link with a node (base64), for
// the link to keep it when it becomes one set by hand.
func (m *Manager) AutoPSK(pubKey string) (string, error) {
	pub, err := keys.ParsePublicKey(pubKey)
	if err != nil {
		return "", err
	}
	psk, err := m.autoPSK(pub)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(psk[:]), nil
}

// Relinks reports whether a link deleted here would be made again by
// itself: both nodes link with every node, and the other one is in the
// mesh now.
func (m *Manager) Relinks(p Peer) bool {
	if !m.autoLinks() {
		return false
	}
	for _, s := range m.Nodes() {
		if !s.Self && s.Key == p.PublicKey {
			return s.Reachable && s.AutoLinks
		}
	}
	return false
}

// dialable keeps the endpoints of a record one can connect to: no
// unspecified or loopback hosts (a node without a name for itself
// announces ":444").
func dialable(public []string) []string {
	var out []string
	for _, s := range public {
		eps, err := mesh.ParseEndpoints(s, mesh.UDP)
		if err != nil || len(eps) != 1 {
			continue
		}
		host, _, _ := net.SplitHostPort(eps[0].Addr)
		if a, err := netip.ParseAddr(host); host == "" || err == nil && (a.IsUnspecified() || a.IsLoopback()) {
			continue
		}
		out = append(out, eps[0].String())
	}
	return out
}

// autoPlan works out the automatic links to add and those to bring in line
// with their node's record (new endpoints or name; renamed holds the name
// each had); skipped says, per node, why it gets none.
func autoPlan(peers []Peer, nodes []mesh.NodeStatus) (add, update []Peer, renamed map[string]string, skipped map[string]string) {
	renamed, skipped = map[string]string{}, map[string]string{}
	if len(nodes) == 0 || !nodes[0].Self || !nodes[0].AutoLinks {
		return nil, nil, renamed, skipped
	}
	self := nodes[0]
	selfDialable := len(dialable(self.Public)) > 0
	byKey := map[string]Peer{}
	for _, p := range peers {
		byKey[p.PublicKey] = p
	}
	all := append([]Peer(nil), peers...)
	clash := func(p Peer, except string) error {
		if strings.EqualFold(p.Name, self.Name) || IfaceName(p.Name) == IfaceName(self.Name) {
			return fmt.Errorf("its name %s is too close to this node's", p.Name)
		}
		for _, o := range all {
			if o.PublicKey == p.PublicKey || strings.EqualFold(o.Name, except) {
				continue
			}
			if strings.EqualFold(o.Name, p.Name) {
				return fmt.Errorf("a link named %s (another key) exists here", o.Name)
			}
			if err := conflict(p, o); err != nil {
				return err
			}
		}
		return nil
	}
	for _, s := range nodes {
		if s.Self || !s.Reachable || !s.AutoLinks || !mesh.ValidPeerName(s.Name) {
			continue
		}
		if _, err := keys.ParsePublicKey(s.Key); err != nil || s.Key == self.Key {
			continue
		}
		eps := strings.Join(dialable(s.Public), ", ")
		if p, ok := byKey[s.Key]; ok {
			if p.Source != sourceAuto || p.Endpoint == eps && p.Name == s.Name {
				continue // set by hand, or as its record says
			}
			q := p
			q.Endpoint = eps
			if p.Name != s.Name {
				q.Name = s.Name
				if err := clash(q, p.Name); err != nil {
					q.Name = p.Name // keep the name, follow the endpoints
				}
			}
			if q.Endpoint == p.Endpoint && q.Name == p.Name {
				continue
			}
			if q.Name != p.Name {
				renamed[q.Name] = p.Name
			}
			update = append(update, q)
			continue
		}
		if eps == "" && !selfDialable {
			skipped[s.Key] = "neither node announces an address the other can connect to"
			continue
		}
		p := Peer{Name: s.Name, PublicKey: s.Key, Endpoint: eps, Source: sourceAuto}
		if err := checkPeer(p); err != nil {
			skipped[s.Key] = err.Error()
			continue
		}
		if err := clash(p, ""); err != nil {
			skipped[s.Key] = err.Error()
			continue
		}
		add = append(add, p)
		all = append(all, p)
	}
	return add, update, renamed, skipped
}

// autoState keeps what the automatic links did, so a node that cannot be
// linked is logged once per reason.
type autoState struct {
	mu      sync.Mutex
	skipped map[string]string // key → reason last logged
}

// autoLink makes the automatic links the mesh calls for and keeps those
// that exist in step with their nodes' records. It runs when the mesh
// changes and every few seconds.
func (m *Manager) autoLink() {
	m.auto.mu.Lock()
	defer m.auto.mu.Unlock()
	if !m.autoLinks() {
		return
	}
	nodes := m.Nodes()
	add, update, renamed, skipped := autoPlan(m.Peers(), nodes)
	via := map[string]string{}
	for _, s := range nodes {
		via[s.Key] = strings.Join(s.Path, " → ")
	}
	changed := false
	save := func(p Peer) bool {
		tp := &store.TunnelPeer{Name: p.Name, PublicKey: p.PublicKey, Endpoint: p.Endpoint, Transport: p.Transport,
			Disabled: p.Disabled, Keepalive: p.Keepalive, Auto: true}
		if err := m.Store.SaveTunnelPeer(tp); err != nil {
			slog.Error("store an automatic link", "node", p.Name, "err", err)
			return false
		}
		changed = true
		return true
	}
	for _, p := range add {
		if !save(p) {
			continue
		}
		to := "connects to us"
		if p.Endpoint != "" {
			to = "at " + p.Endpoint
		}
		slog.Info("linked with a node of the mesh by itself", "node", p.Name, "key", p.PublicKey, "endpoints", p.Endpoint)
		m.audit("info", fmt.Sprintf("linked with node %s by itself (%s): it is in the mesh, reached through %s", p.Name, to, via[p.PublicKey]))
	}
	for _, p := range update {
		if old := renamed[p.Name]; old != "" {
			if !save(p) {
				continue
			}
			if err := m.Store.DeleteTunnelPeer(old); err != nil {
				slog.Error("rename an automatic link", "from", old, "to", p.Name, "err", err)
			}
			m.audit("info", fmt.Sprintf("the automatic link to %s is now named %s, as the node is", old, p.Name))
			continue
		}
		if save(p) {
			slog.Info("automatic link follows its node's record", "node", p.Name, "endpoints", p.Endpoint)
		}
	}
	if m.auto.skipped == nil {
		m.auto.skipped = map[string]string{}
	}
	names := map[string]string{}
	for _, s := range nodes {
		names[s.Key] = s.Name
	}
	for k, why := range skipped {
		if m.auto.skipped[k] != why {
			slog.Warn("no automatic link", "node", names[k], "key", k, "reason", why)
		}
	}
	m.auto.skipped = skipped
	if changed {
		m.Apply()
	}
}

// AutoSkipped lists the nodes of the mesh this node does not link with by
// itself, with why (node name → reason).
func (m *Manager) AutoSkipped() map[string]string {
	m.auto.mu.Lock()
	defer m.auto.mu.Unlock()
	names := map[string]string{}
	for _, s := range m.Nodes() {
		names[s.Key] = s.Name
	}
	out := map[string]string{}
	for k, why := range m.auto.skipped {
		if n := names[k]; n != "" {
			out[n] = why
		}
	}
	return out
}
