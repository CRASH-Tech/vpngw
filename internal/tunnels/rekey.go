package tunnels

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"vpngw/internal/mesh"
	"vpngw/internal/mesh/keys"
)

// A new node key: the neighbours with a link get it over the link (see
// mesh.Rekey) and store it themselves; only those that are down, or that
// declare the link in their environment, need a hand there.

const (
	kvPrivateKey = "tunnel/private_key"
	kvPrevKey    = "tunnel/prev_key" // "key unix-time": the key before the current one
	// prevKeyFor: how long the record names the previous key (as long as
	// other nodes keep a record of a node they no longer reach).
	prevKeyFor = time.Hour
)

// KeyChange is what a new key means for one neighbour.
type KeyChange struct {
	Name string `json:"name"`
	OK   bool   `json:"ok"`             // takes (or took) the new key itself
	Down bool   `json:"down,omitempty"` // no link now: not told
	Why  string `json:"why,omitempty"`  // why not
}

func keyChanges(rs []mesh.RekeyResult) []KeyChange {
	out := make([]KeyChange, 0, len(rs))
	for _, r := range rs {
		out = append(out, KeyChange{Name: r.Name, OK: r.OK, Down: r.Down, Why: r.Why})
	}
	return out
}

func (m *Manager) running() *mesh.Node {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.node
}

// CheckNewKey asks every neighbour with a link whether it would take a new
// key of this node by itself; neighbours without a link are listed as down.
func (m *Manager) CheckNewKey(ctx context.Context) ([]KeyChange, error) {
	if m.KeyConfigured() {
		return nil, errors.New("the key is set with TUNNEL_PRIVATE_KEY; change it there")
	}
	n := m.running()
	if n == nil {
		return m.downChanges(), nil
	}
	probe, err := keys.GeneratePrivateKey() // never used: the check only asks
	if err != nil {
		return nil, err
	}
	return keyChanges(n.Rekey(ctx, probe.Public(), false)), nil
}

// downChanges lists every neighbour as not told (no node runs).
func (m *Manager) downChanges() []KeyChange {
	out := []KeyChange{}
	for _, p := range m.Peers() {
		if !p.Disabled {
			out = append(out, KeyChange{Name: p.Name, Down: true, Why: "the tunnel node does not run"})
		}
	}
	return out
}

// NewKey replaces the generated node key: the neighbours with a link get
// the new public key and store it, then the node restarts with it. It
// returns the new public key and what each neighbour did.
func (m *Manager) NewKey(ctx context.Context) (string, []KeyChange, error) {
	if m.KeyConfigured() {
		return "", nil, errors.New("the key is set with TUNNEL_PRIVATE_KEY; change it there")
	}
	old := m.PublicKey()
	k, err := keys.GeneratePrivateKey()
	if err != nil {
		return "", nil, err
	}
	changes := m.downChanges()
	if n := m.running(); n != nil {
		changes = keyChanges(n.Rekey(ctx, k.Public(), true))
	}
	if err := m.Store.PutKV(kvPrivateKey, m.Box.Seal([]byte(k.String()), kvPrivateKey)); err != nil {
		return "", nil, err
	}
	if old != "" {
		_ = m.Store.PutKV(kvPrevKey, []byte(old+" "+strconv.FormatInt(time.Now().Unix(), 10)))
	}
	pub := k.Public().String()
	var told, not []string
	for _, c := range changes {
		if c.OK {
			told = append(told, c.Name)
		} else {
			not = append(not, c.Name+" ("+c.Why+")")
		}
	}
	msg := "new node key " + pub
	if len(told) > 0 {
		msg += "; taken by " + strings.Join(told, ", ")
	}
	if len(not) > 0 {
		msg += "; to be given by hand to " + strings.Join(not, ", ")
	}
	slog.Info(msg)
	m.Restart()
	return pub, changes, nil
}

// prevKey is the key this node had before, while the record names it.
func (m *Manager) prevKey() string {
	b, err := m.Store.GetKV(kvPrevKey)
	if err != nil {
		return ""
	}
	key, at, _ := strings.Cut(string(b), " ")
	t, err := strconv.ParseInt(at, 10, 64)
	if err != nil || time.Since(time.Unix(t, 0)) > prevKeyFor {
		return ""
	}
	return key
}

// handleRekey decides on a neighbour's new key: a neighbour from the
// database gets it stored (once the answer is sent); one declared in the
// environment cannot be changed here.
func (m *Manager) handleRekey(name string, old, next keys.PublicKey, apply bool) (string, func()) {
	var p *Peer
	for _, o := range m.Peers() {
		if o.PublicKey == old.String() {
			p = &o
			break
		}
	}
	switch {
	case p == nil:
		return "the link is not configured here", nil
	case p.Source == "env":
		return fmt.Sprintf("%s declares the link in its environment: set %s%s_PUBLIC_KEY there", m.SiteName(), envPrefix, p.Name), nil
	}
	for _, o := range m.Peers() {
		if o.PublicKey == next.String() {
			return "the new key is " + o.Name + "'s here", nil
		}
	}
	if !apply {
		return "", nil
	}
	peer := *p
	return "", func() {
		peer.PublicKey = next.String()
		if err := m.Save(peer); err != nil {
			slog.Error("store a neighbour's new key", "node", name, "err", err)
			m.audit("error", fmt.Sprintf("neighbour %s has a new key %s, but it could not be stored: %v", name, next, err))
			return
		}
		if size := m.knownPathMTU(old); size > 0 {
			m.keepPathMTU(next, name, size)
		}
		m.audit("info", fmt.Sprintf("neighbour %s has a new key %s (was %s); stored here", name, next, old))
	}
}

// NodeKey returns this node's private key (for an export of the settings:
// with it a rebuilt node keeps its identity).
func (m *Manager) NodeKey() (string, error) {
	k, err := m.privateKey()
	if err != nil {
		return "", err
	}
	return k.String(), nil
}
