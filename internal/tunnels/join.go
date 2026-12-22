package tunnels

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"time"

	"vpngw/internal/mesh"
	"vpngw/internal/mesh/keys"
	"vpngw/internal/store"
)

// Invitations: this node prints a join string (see mesh.Invitation) and
// keeps the public half of its join key; a node that connects with that key
// and asks to join is stored as a neighbour that connects to us, with a
// fresh PSK, and the invitation is used up.

const (
	// DefaultInviteTTL is how long a join string is valid unless told.
	DefaultInviteTTL = time.Hour
	// MaxInviteTTL bounds the validity of a join string.
	MaxInviteTTL = 7 * 24 * time.Hour
	// inviteMemory: invitations that ended stay listed this long.
	inviteMemory = 7 * 24 * time.Hour
)

// fwMark marks the node's own sockets (they never enter the tunnels).
const fwMark = 0x676f

// Invite is an invitation as the panel lists it.
type Invite struct {
	store.TunnelInvite
	State string // pending, used, expired, revoked
}

// CanInvite says why this node cannot invite others ("" if it can): the
// new node connects to it, so it must accept links. Where it connects is
// given with each invitation (InviteEndpoints suggests it).
func (m *Manager) CanInvite() string {
	if !mesh.ValidPeerName(m.SiteName()) {
		return "this node's name " + m.SiteName() + " is not valid: set NODE_NAME"
	}
	if l, _ := m.Listen(); len(l) == 0 {
		return "this node does not accept links: TUNNEL_LISTEN is off (set it, e.g. 0.0.0.0:444)"
	}
	if st := m.Status(); st.Running && len(st.Info.Listen) == 0 && len(st.Info.ListenFailed) > 0 {
		return "this node does not accept links: " + st.Info.ListenFailed[0]
	}
	return ""
}

// InviteEndpoints suggests where a new node connects to this one:
// TUNNEL_PUBLIC_ENDPOINTS, or VPN_HOSTNAME with the TUNNEL_LISTEN ports;
// "" when that is no usable address. The operator may give another one
// (behind a load balancer or NAT only they know it).
func (m *Manager) InviteEndpoints() string {
	eps := m.PublicEndpoints()
	if checkReach(eps) != nil {
		return ""
	}
	return endpointList(eps)
}

// ReachEndpoints parses addresses a node is to be reached at, as typed:
// host:port, several separated by commas; udp://, aead:// or tls:// for
// the transport (default TUNNEL_TRANSPORT).
func (m *Manager) ReachEndpoints(s string) ([]mesh.Endpoint, error) {
	eps, err := mesh.ParseEndpoints(s, m.Cfg.Str("TUNNEL_TRANSPORT"))
	if err != nil {
		return nil, err
	}
	return eps, checkReach(eps)
}

func checkReach(eps []mesh.Endpoint) error {
	if len(eps) == 0 {
		return errors.New("no address to connect to: give host:port")
	}
	for _, e := range eps {
		host, _, _ := net.SplitHostPort(e.Addr)
		if a, err := netip.ParseAddr(host); host == "" || err == nil && a.IsUnspecified() {
			return fmt.Errorf("%s: not an address to connect to", e)
		}
	}
	return nil
}

func endpointList(eps []mesh.Endpoint) string {
	s := make([]string, len(eps))
	for i, e := range eps {
		s[i] = e.String()
	}
	return strings.Join(s, ", ")
}

// Invite creates an invitation valid for ttl and returns its join string.
// The new node connects to endpoints (see ReachEndpoints; "" for
// InviteEndpoints). The string is shown once: only the public half of its
// key is kept.
func (m *Manager) Invite(ttl time.Duration, by, endpoints string) (string, time.Time, error) {
	if why := m.CanInvite(); why != "" {
		return "", time.Time{}, errors.New(why)
	}
	if ttl <= 0 {
		ttl = DefaultInviteTTL
	}
	if ttl > MaxInviteTTL {
		return "", time.Time{}, fmt.Errorf("an invitation is valid for at most %s", MaxInviteTTL)
	}
	if strings.TrimSpace(endpoints) == "" {
		if endpoints = m.InviteEndpoints(); endpoints == "" {
			return "", time.Time{}, errors.New("give the address the new node connects to (host:port): this node knows none (TUNNEL_PUBLIC_ENDPOINTS, VPN_HOSTNAME)")
		}
	}
	eps, err := m.ReachEndpoints(endpoints)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("address to connect to: %v", err)
	}
	k, err := m.privateKey()
	if err != nil {
		return "", time.Time{}, err
	}
	jk, err := keys.GeneratePrivateKey()
	if err != nil {
		return "", time.Time{}, err
	}
	now := time.Now()
	inv := mesh.Invitation{Name: m.SiteName(), Key: k.Public(), Endpoints: eps, JoinKey: jk,
		Expires: now.Add(ttl).Truncate(time.Second)}
	if err := m.Store.AddTunnelInvite(&store.TunnelInvite{JoinKey: jk.Public().String(), CreatedAt: now, ExpiresAt: inv.Expires, CreatedBy: by}); err != nil {
		return "", time.Time{}, err
	}
	slog.Info("mesh invitation created", "by", by, "expires", inv.Expires.UTC().Format(time.RFC3339), "join_key", jk.Public().String(), "connect_to", endpointList(eps))
	return inv.String(), inv.Expires, nil
}

// Invites lists the invitations (those ended over a week ago are dropped).
func (m *Manager) Invites() []Invite {
	ivs, err := m.Store.TunnelInvites(time.Now().Add(-inviteMemory))
	if err != nil {
		slog.Error("mesh invitations", "err", err)
		return nil
	}
	now := time.Now()
	out := make([]Invite, 0, len(ivs))
	for _, iv := range ivs {
		out = append(out, Invite{TunnelInvite: iv, State: inviteState(&iv, now)})
	}
	return out
}

func inviteState(iv *store.TunnelInvite, now time.Time) string {
	switch {
	case !iv.UsedAt.IsZero():
		return "used"
	case !iv.RevokedAt.IsZero():
		return "revoked"
	case now.After(iv.ExpiresAt):
		return "expired"
	}
	return "pending"
}

// RevokeInvite revokes an unused invitation.
func (m *Manager) RevokeInvite(joinKey string) error {
	if err := m.Store.RevokeTunnelInvite(joinKey); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return errors.New("no such unused invitation")
		}
		return err
	}
	return nil
}

func randomPSK() string {
	var b [32]byte
	_, _ = rand.Read(b[:])
	return base64.StdEncoding.EncodeToString(b[:])
}

// answerJoin answers a node that connects with a join key (mesh.Node.OnJoin).
// It runs in the listener's goroutine: nothing here waits on the network.
func (m *Manager) answerJoin(invite keys.PublicKey, req mesh.JoinRequest, version int) *mesh.JoinAnswer {
	m.answerMu.Lock()
	defer m.answerMu.Unlock()
	iv, err := m.Store.TunnelInvite(invite.String())
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			slog.Error("mesh invitation lookup", "err", err)
		}
		return nil
	}
	refuse := func(text string) *mesh.JoinAnswer {
		slog.Warn("mesh join refused", "node", req.Name, "key", req.Key, "reason", text)
		m.audit("warn", fmt.Sprintf("refused node %s (key %s) joining the mesh: %s", req.Name, req.Key, text))
		return &mesh.JoinAnswer{Error: text}
	}
	switch inviteState(iv, time.Now()) {
	case "used":
		if iv.UsedByKey == req.Key {
			// The node did not get our answer: the same one again.
			for _, p := range m.Peers() {
				if p.PublicKey == req.Key && p.PSK != "" {
					return &mesh.JoinAnswer{Name: m.SiteName(), PSK: p.PSK}
				}
			}
		}
		return refuse("the invitation has been used already" + by(iv.UsedByName))
	case "revoked":
		return refuse("the invitation was revoked")
	case "expired":
		return refuse("the invitation expired " + iv.ExpiresAt.UTC().Format(time.RFC3339))
	}
	if version < mesh.ProtocolVersion {
		return refuse(fmt.Sprintf("the node runs an older vpngw (protocol %d, here %d): update it", version, mesh.ProtocolVersion))
	}
	p := Peer{Name: req.Name, PublicKey: req.Key, PSK: randomPSK(), Source: "admin"}
	if err := m.checkJoiner(p); err != nil {
		return refuse(err.Error())
	}
	addr, _ := netip.ParseAddr(req.Address)
	moveTo, taker, ok := m.joinerAddress(req.Key, addr, req.AddrAuto)
	if !ok {
		return refuse(fmt.Sprintf("its overlay address %s, set by hand there (TUNNEL_ADDRESS), is used by node %s: change or clear it there", addr, taker))
	}
	if err := m.Save(p); err != nil {
		slog.Error("mesh join: store the node", "err", err)
		return &mesh.JoinAnswer{Error: "the node could not store the link: see its log"}
	}
	if err := m.Store.UseTunnelInvite(iv.JoinKey, req.Key, req.Name); err != nil {
		slog.Error("mesh join: mark the invitation used", "err", err)
	}
	slog.Info("node joined the mesh through an invitation", "node", req.Name, "key", req.Key)
	msg := fmt.Sprintf("node %s (key %s) joined the mesh through an invitation created by %s", req.Name, req.Key, iv.CreatedBy)
	ans := &mesh.JoinAnswer{Name: m.SiteName(), PSK: p.PSK}
	if moveTo.IsValid() {
		ans.Address = moveTo.String()
		msg += fmt.Sprintf("; its overlay address %s is used by node %s, so it moves to %s", addr, taker, moveTo)
	}
	m.audit("info", msg)
	return ans
}

func by(name string) string {
	if name == "" {
		return ""
	}
	return " (by " + name + ")"
}

// checkJoiner checks that a node asking to join fits in: a free name and a
// key not linked yet (its address: joinerAddress).
func (m *Manager) checkJoiner(p Peer) error {
	if !mesh.ValidPeerName(p.Name) {
		return fmt.Errorf("the node name %q is not valid: letters, digits, '-' and '_' only, at most 32 characters (NODE_NAME there)", p.Name)
	}
	if _, err := keys.ParsePublicKey(p.PublicKey); err != nil {
		return errors.New("the request has no valid node key")
	}
	if p.PublicKey == m.PublicKey() {
		return errors.New("the node has this node's own key")
	}
	if strings.EqualFold(p.Name, m.SiteName()) {
		return fmt.Errorf("the name %s is this node's own: set another NODE_NAME there", p.Name)
	}
	for _, o := range m.Peers() {
		switch {
		case o.PublicKey == p.PublicKey:
			return fmt.Errorf("the node is linked with %s already", m.SiteName())
		case strings.EqualFold(o.Name, p.Name):
			return fmt.Errorf("%s has a link named %s already: set another NODE_NAME there", m.SiteName(), p.Name)
		case o.Interface() == p.Interface():
			return fmt.Errorf("the name %s is too close to %s (both get interface %s): set another NODE_NAME there", p.Name, o.Name, p.Interface())
		}
	}
	for _, s := range m.Nodes() {
		if s.Key == p.PublicKey {
			continue // the node is in the mesh already: another link to it
		}
		switch {
		case strings.EqualFold(s.Name, p.Name):
			return fmt.Errorf("the name %s is taken in the mesh by another node: set another NODE_NAME there", p.Name)
		case !s.Self && IfaceName(s.Name) == p.Interface():
			return fmt.Errorf("the name %s is too close to node %s (both get interface %s): set another NODE_NAME there", p.Name, s.Name, p.Interface())
		}
	}
	return nil
}

// Join links this node with the node of a join string: it connects with
// the string's key, gets the PSK of the link and stores the node as a
// neighbour to connect to. endpoints, if given, replace the string's
// addresses of that node (see ReachEndpoints). It returns the neighbour's
// name.
func (m *Manager) Join(ctx context.Context, s, endpoints string) (string, error) {
	inv, err := mesh.ParseInvitation(s)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(endpoints) != "" {
		if inv.Endpoints, err = m.ReachEndpoints(endpoints); err != nil {
			return "", fmt.Errorf("address to connect to: %v", err)
		}
	}
	m.joinMu.Lock()
	defer m.joinMu.Unlock()
	if inv.Key.String() == m.PublicKey() {
		return "", errors.New("this join string is this node's own: use it on the node that is to join")
	}
	for _, p := range m.Peers() {
		if p.PublicKey == inv.Key.String() {
			return p.Name, &AlreadyLinked{Name: p.Name}
		}
		if strings.EqualFold(p.Name, inv.Name) {
			return "", fmt.Errorf("a link named %s exists here already (with another key)", p.Name)
		}
	}
	name := m.SiteName()
	if !mesh.ValidPeerName(name) {
		return "", fmt.Errorf("this node's name %q is not valid: set NODE_NAME", name)
	}
	k, err := m.privateKey()
	if err != nil {
		return "", err
	}
	addr, auto := m.NodeAddress()
	ans, err := mesh.Join(ctx, inv, mesh.JoinOptions{
		Request: mesh.JoinRequest{Key: k.Public().String(), Name: name, Address: addr.Addr().String(), AddrAuto: auto},
		MTU:     m.Cfg.Int("TUNNEL_MTU"), FwMark: fwMark, TLSInsecure: m.Cfg.Bool("TUNNEL_TLS_INSECURE"),
	})
	if err != nil {
		return "", err
	}
	peerName := inv.Name
	if ans.Name != "" && mesh.ValidPeerName(ans.Name) {
		peerName = ans.Name
	}
	p := Peer{Name: peerName, PublicKey: inv.Key.String(), Endpoint: endpointList(inv.Endpoints), PSK: ans.PSK, Source: "admin"}
	if err := m.Validate(p); err != nil {
		return "", fmt.Errorf("%s admitted this node, but the link cannot be stored here: %v", peerName, err)
	}
	moved := netip.Addr{}
	if a, err := netip.ParseAddr(ans.Address); err == nil && a.Is4() && auto && a != addr.Addr() {
		if err := m.setAutoAddress(a); err != nil {
			return "", fmt.Errorf("keep the overlay address %s from %s: %w", a, peerName, err)
		}
		moved = a
	}
	if err := m.Save(p); err != nil {
		return "", err
	}
	slog.Info("joined the mesh", "through", peerName, "key", p.PublicKey)
	msg := fmt.Sprintf("joined the mesh through node %s (key %s)", peerName, p.PublicKey)
	if moved.IsValid() {
		msg += fmt.Sprintf("; overlay address %s is used in the mesh, this node moved to %s", addr.Addr(), moved)
		m.Restart()
	}
	m.audit("info", msg)
	return peerName, nil
}

// AlreadyLinked: the join string is of a node this one is linked with.
type AlreadyLinked struct{ Name string }

func (e *AlreadyLinked) Error() string { return "this node is linked with " + e.Name + " already" }

// joinFromEnv uses TUNNEL_JOIN once: it joins unless this node is linked
// with the string's node already, and retries while the string is valid
// and the node cannot be reached.
func (m *Manager) joinFromEnv(ctx context.Context) {
	s := m.Cfg.Str("TUNNEL_JOIN")
	if s == "" {
		return
	}
	inv, err := mesh.ParseInvitation(s)
	if err != nil {
		m.setJoinErr("TUNNEL_JOIN: " + err.Error()) // reported at startup too
		return
	}
	backoff := 5 * time.Second
	for ctx.Err() == nil {
		name, err := m.Join(ctx, s, "")
		var linked *AlreadyLinked
		var refused *mesh.JoinRefused
		switch {
		case err == nil:
			m.setJoinErr("")
			slog.Info("TUNNEL_JOIN: linked with " + name + "; the string is used up and may be removed")
			return
		case errors.As(err, &linked):
			m.setJoinErr("")
			slog.Debug("TUNNEL_JOIN: linked already", "node", linked.Name)
			return
		case errors.As(err, &refused), time.Now().After(inv.Expires):
			m.setJoinErr("TUNNEL_JOIN: " + err.Error())
			slog.Error("TUNNEL_JOIN: not joined", "err", err)
			return
		case ctx.Err() != nil:
			return
		}
		m.setJoinErr("TUNNEL_JOIN: " + err.Error())
		slog.Warn("TUNNEL_JOIN: not joined yet, retrying", "err", err, "retry", backoff.String())
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, time.Minute)
	}
}

func (m *Manager) setJoinErr(s string) {
	m.mu.Lock()
	m.joinErr = s
	m.mu.Unlock()
}

func (m *Manager) audit(level, msg string) {
	if m.Audit != nil {
		m.Audit(level, msg)
	}
}
