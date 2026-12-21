package mesh

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"vpngw/internal/mesh/keys"
)

func TestInvitationRoundTrip(t *testing.T) {
	inv := Invitation{Name: "gw-1", Key: genKey(t).Public(), JoinKey: genKey(t),
		Endpoints: []Endpoint{{UDP, "gw1.example.com:444"}, {TLS, "gw1-isp2.example.com:8444"}},
		Expires:   time.Unix(1900000000, 0)}
	s := inv.String()
	if !strings.HasPrefix(s, InvitationPrefix) {
		t.Fatalf("join string %q", s)
	}
	// Wrapped when copied: spaces and line breaks inside are ignored.
	wrapped := s[:30] + "\n  " + s[30:60] + " " + s[60:] + "\n"
	got, err := ParseInvitation(wrapped)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != inv.Name || got.Key != inv.Key || got.JoinKey != inv.JoinKey || !got.Expires.Equal(inv.Expires) ||
		len(got.Endpoints) != 2 || got.Endpoints[0] != inv.Endpoints[0] || got.Endpoints[1] != inv.Endpoints[1] {
		t.Fatalf("parsed %+v, want %+v", got, inv)
	}
	for in, want := range map[string]string{
		"hello":                        "starts with",
		s[:len(s)-10]:                  "damaged",
		InvitationPrefix + "@@@@":      "damaged",
		InvitationPrefix + "e30":       "version 0", // {}
		strings.Replace(s, "v", "", 1): "starts with",
	} {
		if _, err := ParseInvitation(in); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("ParseInvitation(%q) = %v, want %q", in, err, want)
		}
	}
}

// inviter plays the panel of the inviting node: one invitation, answered
// again for the node that used it.
type inviter struct {
	mu      sync.Mutex
	invite  keys.PublicKey
	used    string // key of the node that joined
	psk     string
	refuse  string
	n       *Node
	joinees []PeerConfig
}

func (iv *inviter) onJoin(invite keys.PublicKey, req JoinRequest, ver int) *JoinAnswer {
	iv.mu.Lock()
	defer iv.mu.Unlock()
	if invite != iv.invite {
		return nil
	}
	switch {
	case iv.refuse != "":
		return &JoinAnswer{Error: iv.refuse}
	case iv.used == req.Key:
		return &JoinAnswer{Name: "A", PSK: iv.psk}
	case iv.used != "":
		return &JoinAnswer{Error: "the invitation has been used already"}
	}
	pub, err := keys.ParsePublicKey(req.Key)
	if err != nil || ver != ProtocolVersion {
		return &JoinAnswer{Error: "bad request"}
	}
	iv.used, iv.psk = req.Key, "joined-psk"
	iv.joinees = append(iv.joinees, PeerConfig{Name: req.Name, PublicKey: pub, PSK: DerivePSK(iv.psk), Interface: IfaceName(req.Name)})
	if err := iv.n.SetPeers(iv.joinees); err != nil {
		return &JoinAnswer{Error: err.Error()}
	}
	return &JoinAnswer{Name: "A", PSK: iv.psk}
}

func TestJoin(t *testing.T) {
	for _, tr := range []string{UDP, AEAD, TLS} {
		t.Run(tr, func(t *testing.T) {
			ka, kb, kc := genKey(t), genKey(t), genKey(t)
			join := genKey(t)
			aAddr := freePort(t, network(tr))
			iv := &inviter{invite: join.Public()}
			ds, logs := &devices{}, &logBuf{}
			cfg := fastConfig("A", ka, "10.255.0.1/32", ds, logs)
			cfg.Listen, cfg.TLSHost = []Endpoint{{tr, aAddr}}, "node.example"
			a := startNodeWith(t, cfg, nil, ds, logs, func(n *Node) { iv.n = n; n.OnJoin = iv.onJoin })

			inv := Invitation{Name: "A", Key: ka.Public(), Endpoints: []Endpoint{{tr, aAddr}}, JoinKey: join, Expires: time.Now().Add(time.Hour)}
			parsed, err := ParseInvitation(inv.String())
			if err != nil {
				t.Fatal(err)
			}
			opts := JoinOptions{Request: JoinRequest{Key: kb.Public().String(), Name: "B"}, Wait: 400 * time.Millisecond, TLSInsecure: true}
			ans, err := Join(context.Background(), parsed, opts)
			if err != nil {
				t.Fatal(err)
			}
			if ans.Name != "A" || ans.PSK != "joined-psk" {
				t.Fatalf("answer %+v", ans)
			}
			// A lost answer: asking again gets the same one.
			if again, err := Join(context.Background(), parsed, opts); err != nil || again.PSK != ans.PSK {
				t.Fatalf("again: %+v, %v", again, err)
			}
			// Another node with the same string is turned down, with the reason.
			other := opts
			other.Request = JoinRequest{Key: kc.Public().String(), Name: "C"}
			var refused *JoinRefused
			if _, err := Join(context.Background(), parsed, other); !errors.As(err, &refused) || !strings.Contains(err.Error(), "used already") {
				t.Fatalf("second node: %v", err)
			}
			// B links with its own key and the PSK it was given.
			b := runNode(t, "B", "10.255.0.2/32", kb, nil,
				[]PeerConfig{{Name: "A", PublicKey: ka.Public(), PSK: DerivePSK(ans.PSK), Interface: "gp-a", Endpoints: parsed.Endpoints, TLSInsecure: true}}, nil)
			expectPacket(t, b.devs.get(t, "gp-a"), a.devs.get(t, "gp-b"), "b to a")
			expectPacket(t, a.devs.get(t, "gp-b"), b.devs.get(t, "gp-a"), "a to b")
			// A join session is no link: A has only B's real one.
			if st := peerStatus(a.Node, "B"); len(st.Links) != 1 {
				t.Fatalf("links of B at A: %+v", st.Links)
			}
		})
	}
}

func TestJoinRefusedAndUnknown(t *testing.T) {
	ka, kb := genKey(t), genKey(t)
	join := genKey(t)
	aAddr := freePort(t, "udp")
	iv := &inviter{invite: join.Public(), refuse: "the name B is taken in the mesh"}
	ds, logs := &devices{}, &logBuf{}
	cfg := fastConfig("A", ka, "10.255.0.1/32", ds, logs)
	cfg.Listen = []Endpoint{{UDP, aAddr}}
	startNodeWith(t, cfg, nil, ds, logs, func(n *Node) { iv.n = n; n.OnJoin = iv.onJoin })
	opts := JoinOptions{Request: JoinRequest{Key: kb.Public().String(), Name: "B"}, Wait: 300 * time.Millisecond}
	inv := Invitation{Name: "A", Key: ka.Public(), Endpoints: []Endpoint{{UDP, aAddr}}, JoinKey: join, Expires: time.Now().Add(time.Hour)}

	var refused *JoinRefused
	if _, err := Join(context.Background(), inv, opts); !errors.As(err, &refused) || refused.Text != "the name B is taken in the mesh" {
		t.Fatalf("refused join: %v", err)
	}
	// A key that is no invitation is refused like any unknown key.
	inv.JoinKey = genKey(t)
	_, err := Join(context.Background(), inv, opts)
	if err == nil || errors.As(err, &refused) || !strings.Contains(err.Error(), "invitation is unknown there") {
		t.Fatalf("unknown join key: %v", err)
	}
	waitFor(t, "refusal logged", time.Second, func() bool { return strings.Contains(logs.String(), "unknown key") })
	// An expired string is not even tried.
	inv.Expires = time.Now().Add(-time.Minute)
	if _, err := Join(context.Background(), inv, opts); !errors.As(err, &refused) || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired: %v", err)
	}
}
