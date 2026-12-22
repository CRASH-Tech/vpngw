package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// TunnelPeer is a remote site configured in the admin panel.
type TunnelPeer struct {
	Name      string
	PublicKey string
	Endpoint  string
	Transport string
	PSK       []byte // encrypted; nil = node default
	Subnets   []string
	Exit      bool
	NAT       bool
	Disabled  bool
	Keepalive int
	Address   string   // tunnel address handed to the site ("" = automatic)
	Allow     []string // networks the site may reach through this node
	Auto      bool     // linked by itself: the node is in the mesh (endpoints follow its record)
	UpdatedAt time.Time
}

// TunnelPeers returns all peers.
func (s *Store) TunnelPeers() ([]TunnelPeer, error) {
	rows, err := s.db.Query(`SELECT name, public_key, endpoint, transport, psk, subnets, exit, nat, disabled, keepalive, updated_at,
		address, allow, auto FROM tunnel_peers ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TunnelPeer
	for rows.Next() {
		var p TunnelPeer
		var subnets, allow string
		var exit, nat, dis, auto int
		var ua int64
		if err := rows.Scan(&p.Name, &p.PublicKey, &p.Endpoint, &p.Transport, &p.PSK, &subnets, &exit, &nat, &dis, &p.Keepalive, &ua,
			&p.Address, &allow, &auto); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(subnets), &p.Subnets)
		_ = json.Unmarshal([]byte(allow), &p.Allow)
		p.Exit, p.NAT, p.Disabled, p.Auto, p.UpdatedAt = exit != 0, nat != 0, dis != 0, auto != 0, tm(ua)
		out = append(out, p)
	}
	return out, rows.Err()
}

// SaveTunnelPeer inserts or replaces a peer.
func (s *Store) SaveTunnelPeer(p *TunnelPeer) error {
	subnets, _ := json.Marshal(nonNil(p.Subnets))
	allow, _ := json.Marshal(nonNil(p.Allow))
	_, err := s.db.Exec(`INSERT INTO tunnel_peers(name, public_key, endpoint, transport, psk, subnets, exit, nat, disabled, keepalive, updated_at,
		address, allow, auto) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(name) DO UPDATE SET public_key=excluded.public_key, endpoint=excluded.endpoint, transport=excluded.transport,
		psk=excluded.psk, subnets=excluded.subnets, exit=excluded.exit, nat=excluded.nat, disabled=excluded.disabled,
		keepalive=excluded.keepalive, updated_at=excluded.updated_at, address=excluded.address, allow=excluded.allow, auto=excluded.auto`,
		p.Name, p.PublicKey, p.Endpoint, p.Transport, p.PSK, string(subnets), b2i(p.Exit), b2i(p.NAT), b2i(p.Disabled), p.Keepalive, now(),
		p.Address, string(allow), b2i(p.Auto))
	return err
}

// DeleteTunnelPeer removes a peer.
func (s *Store) DeleteTunnelPeer(name string) error {
	res, err := s.db.Exec(`DELETE FROM tunnel_peers WHERE name=?`, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// TunnelInvite is an invitation to join the mesh through this node.
type TunnelInvite struct {
	JoinKey    string // public half of the one-time join key
	CreatedAt  time.Time
	ExpiresAt  time.Time
	CreatedBy  string
	RevokedAt  time.Time // zero = not revoked
	UsedAt     time.Time // zero = not used
	UsedByKey  string    // the joined node's public key
	UsedByName string
}

const inviteCols = `join_key, created_at, expires_at, created_by, revoked_at, used_at, used_by_key, used_by_name`

func scanInvite(sc interface{ Scan(...any) error }) (*TunnelInvite, error) {
	var iv TunnelInvite
	var ca, ea, ra, ua int64
	if err := sc.Scan(&iv.JoinKey, &ca, &ea, &iv.CreatedBy, &ra, &ua, &iv.UsedByKey, &iv.UsedByName); err != nil {
		return nil, err
	}
	iv.CreatedAt, iv.ExpiresAt = tm(ca), tm(ea)
	if ra != 0 {
		iv.RevokedAt = tm(ra)
	}
	if ua != 0 {
		iv.UsedAt = tm(ua)
	}
	return &iv, nil
}

// AddTunnelInvite stores a new invitation.
func (s *Store) AddTunnelInvite(iv *TunnelInvite) error {
	_, err := s.db.Exec(`INSERT INTO tunnel_invites(`+inviteCols+`) VALUES (?,?,?,?,0,0,'','')`,
		iv.JoinKey, iv.CreatedAt.Unix(), iv.ExpiresAt.Unix(), iv.CreatedBy)
	return err
}

// TunnelInvite returns the invitation of a join key, or ErrNotFound.
func (s *Store) TunnelInvite(joinKey string) (*TunnelInvite, error) {
	iv, err := scanInvite(s.db.QueryRow(`SELECT `+inviteCols+` FROM tunnel_invites WHERE join_key=?`, joinKey))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return iv, err
}

// TunnelInvites returns the invitations, newest first, after dropping
// those that ended (expired, used or revoked) before forgetBefore.
func (s *Store) TunnelInvites(forgetBefore time.Time) ([]TunnelInvite, error) {
	f := forgetBefore.Unix()
	if _, err := s.db.Exec(`DELETE FROM tunnel_invites WHERE expires_at < ? OR (used_at > 0 AND used_at < ?) OR (revoked_at > 0 AND revoked_at < ?)`, f, f, f); err != nil {
		return nil, err
	}
	rows, err := s.db.Query(`SELECT ` + inviteCols + ` FROM tunnel_invites ORDER BY created_at DESC, join_key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TunnelInvite
	for rows.Next() {
		iv, err := scanInvite(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *iv)
	}
	return out, rows.Err()
}

// UseTunnelInvite marks an invitation used by a node.
func (s *Store) UseTunnelInvite(joinKey, byKey, byName string) error {
	_, err := s.db.Exec(`UPDATE tunnel_invites SET used_at=?, used_by_key=?, used_by_name=? WHERE join_key=?`, now(), byKey, byName, joinKey)
	return err
}

// RevokeTunnelInvite revokes an unused invitation; ErrNotFound if there is
// no such unused one.
func (s *Store) RevokeTunnelInvite(joinKey string) error {
	res, err := s.db.Exec(`UPDATE tunnel_invites SET revoked_at=? WHERE join_key=? AND used_at=0 AND revoked_at=0`, now(), joinKey)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}
