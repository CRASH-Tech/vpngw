package mesh

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"vpngw/internal/mesh/keys"
)

// Joining. A node that accepts links invites another one with a join string:
// its name, endpoints and public key, and the private half of a one-time
// join key pair whose public half it keeps as a pending invitation. The new
// node connects with the join key as its static key; message 1 of the
// handshake carries its own public key and name (a JoinRequest), message 2
// the answer: the inviting node's name and a fresh PSK for the link, or why
// it refuses. Both are encrypted and authenticated by the handshake. The new
// node then links with its own key, as any neighbour.

// InvitationPrefix starts every join string.
const InvitationPrefix = "vpngw-join:"

// Invitation is what a join string carries.
type Invitation struct {
	Name      string         // the inviting node
	Key       keys.PublicKey // its public key
	Endpoints []Endpoint     // where it accepts links
	JoinKey   keys.PrivateKey
	Expires   time.Time
}

type invitationJSON struct {
	V int      `json:"v"`
	N string   `json:"n"`
	K string   `json:"k"`
	E []string `json:"e"`
	J string   `json:"j"`
	X int64    `json:"x"`
}

// String encodes the invitation as a join string.
func (i Invitation) String() string {
	eps := make([]string, len(i.Endpoints))
	for k, e := range i.Endpoints {
		eps[k] = e.String()
	}
	b, _ := json.Marshal(invitationJSON{V: 1, N: i.Name, K: i.Key.String(), E: eps, J: i.JoinKey.String(), X: i.Expires.Unix()})
	return InvitationPrefix + base64.RawURLEncoding.EncodeToString(b)
}

// ParseInvitation decodes a join string; spaces and line breaks inside (a
// string wrapped when copied) are ignored.
func ParseInvitation(s string) (Invitation, error) {
	s = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, s)
	rest, ok := strings.CutPrefix(s, InvitationPrefix)
	if !ok {
		return Invitation{}, fmt.Errorf("a join string starts with %s", InvitationPrefix)
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(rest, "="))
	if err != nil {
		return Invitation{}, errors.New("the join string is damaged (copied incompletely?)")
	}
	var j invitationJSON
	if err := json.Unmarshal(raw, &j); err != nil {
		return Invitation{}, errors.New("the join string is damaged (copied incompletely?)")
	}
	if j.V != 1 {
		return Invitation{}, fmt.Errorf("join string of version %d: update this vpngw", j.V)
	}
	inv := Invitation{Name: j.N, Expires: time.Unix(j.X, 0)}
	if !ValidPeerName(inv.Name) {
		return Invitation{}, fmt.Errorf("the join string names the node %q, not a valid node name", j.N)
	}
	if inv.Key, err = keys.ParsePublicKey(j.K); err != nil {
		return Invitation{}, errors.New("the join string has no valid node key")
	}
	if inv.JoinKey, err = keys.ParsePrivateKey(j.J); err != nil {
		return Invitation{}, errors.New("the join string has no valid join key")
	}
	if inv.Endpoints, err = ParseEndpoints(strings.Join(j.E, ","), UDP); err != nil {
		return Invitation{}, fmt.Errorf("the join string has a bad endpoint: %v", err)
	}
	if len(inv.Endpoints) == 0 {
		return Invitation{}, errors.New("the join string has no endpoint")
	}
	if j.X <= 0 {
		return Invitation{}, errors.New("the join string has no expiry")
	}
	return inv, nil
}

// JoinRequest is what a joining node tells about itself.
type JoinRequest struct {
	Key     string `json:"key"`            // its own public key
	Name    string `json:"name"`           // its node name
	Address string `json:"addr,omitempty"` // its overlay address
	// AddrAuto: the address is automatic, so the inviting node may give it
	// another one (JoinAnswer.Address) when it is taken in the mesh.
	AddrAuto bool `json:"aa,omitempty"`
}

// JoinAnswer is the inviting node's answer: its name and the PSK of the
// link, or Error.
type JoinAnswer struct {
	Name string `json:"name,omitempty"`
	PSK  string `json:"psk,omitempty"`
	// Address: the joining node's address is taken in the mesh; it uses
	// this one, free there, instead.
	Address string `json:"addr,omitempty"`
	Error   string `json:"error,omitempty"`
}

// JoinRefused is a join the inviting node turned down; trying again does
// not help.
type JoinRefused struct {
	Node string
	Text string
}

func (e *JoinRefused) Error() string { return e.Node + " refused the join: " + e.Text }

// JoinOptions describe the joining node.
type JoinOptions struct {
	Request     JoinRequest
	MTU         int
	FwMark      int
	Wait        time.Duration // per attempt (0 = 5s)
	TLSInsecure bool          // accept a self-signed certificate of a tls endpoint
}

// Join asks the node of the invitation to admit this one. It tries the
// endpoints in order (udp ones twice: a datagram may be lost, and the
// inviting node answers a repeated request again).
func Join(ctx context.Context, inv Invitation, o JoinOptions) (*JoinAnswer, error) {
	if o.Wait <= 0 {
		o.Wait = 5 * time.Second
	}
	if o.MTU <= 0 {
		o.MTU = 1320
	}
	if time.Now().After(inv.Expires) {
		return nil, &JoinRefused{Node: inv.Name, Text: fmt.Sprintf("the join string expired %s", inv.Expires.UTC().Format(time.RFC3339))}
	}
	var errs []string
	for _, ep := range inv.Endpoints {
		tries := 1
		if ep.Transport == UDP {
			tries = 2
		}
		for t := 0; t < tries; t++ {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			hello := newClientHello(o.Request.Name, o.MTU, &o.Request)
			sess, sh, err := handshake(ep, inv.JoinKey, inv.Key, [32]byte{}, hello, o.FwMark, o.Wait, "", o.TLSInsecure)
			if err != nil {
				why := classify(err, ep)
				if why.Kind == "noanswer" || why.Kind == "rejected" || why.Kind == "psk" {
					why.Text = "no answer to the join key: the invitation is unknown there (revoked, or that node lost its data), or a firewall drops the traffic"
				}
				if t == tries-1 {
					errs = append(errs, ep.String()+": "+why.Text)
				}
				continue
			}
			sess.Close()
			switch {
			case sh.Join == nil:
				return nil, &JoinRefused{Node: inv.Name, Text: "it does not support joining: update vpngw there"}
			case sh.Join.Error != "":
				return nil, &JoinRefused{Node: inv.Name, Text: sh.Join.Error}
			case sh.Join.PSK == "":
				return nil, &JoinRefused{Node: inv.Name, Text: "it answered without a key for the link"}
			}
			return sh.Join, nil
		}
	}
	return nil, fmt.Errorf("cannot reach %s: %s", inv.Name, strings.Join(errs, "; "))
}
